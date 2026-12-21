use anyhow::{Context, Result};
use colored::Colorize;
use phantom_core::config::PhantomConfig;
use phantom_core::dotenv::DotenvFile;
use phantom_core::token::PhantomToken;
use serde::Serialize;
use std::io::Write;
use std::path::Path;

pub fn run(oneline: bool, json: bool) -> Result<()> {
    let project_dir = crate::util::project_dir()?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&metadata_status(&project_dir))?
        );
        return Ok(());
    }
    write_human(&project_dir, oneline, &mut std::io::stdout().lock())
}

/// The human and `--oneline` views. Read-only: the managed dotenv is parsed
/// for placeholder names, and the vault is never opened.
fn write_human(project_dir: &Path, oneline: bool, out: &mut dyn Write) -> Result<()> {
    let config_path = project_dir.join(".phantom.toml");

    let Some(config) =
        crate::util::load_config_if_present(&config_path).context(crate::util::LOAD_CONFIG_FIX)?
    else {
        if oneline {
            writeln!(out, "not initialized")?;
        } else {
            writeln!(out,
                "{} Not initialized: no .phantom.toml in {}. Run {} to protect this project, or cd into a project that already has one.",
                "!".yellow().bold(),
                project_dir.display(),
                "phantom init".cyan().bold()
            )?;
        }
        return Ok(());
    };
    let legacy = super::legacy_proxy::inspect(project_dir);
    match &legacy {
        super::legacy_proxy::LegacyState::Missing => {}
        super::legacy_proxy::LegacyState::Authenticated(_) => {
            eprintln!("warning: authenticated legacy v0.7.3 proxy state detected")
        }
        super::legacy_proxy::LegacyState::Unverified(_) => {
            eprintln!("warning: unverified legacy v0.7.3 proxy state detected")
        }
        super::legacy_proxy::LegacyState::Unsafe(_) => {
            eprintln!("warning: unsafe legacy v0.7.3 proxy state detected")
        }
    }
    let managed = phantom_core::managed_dotenv::resolve_dotenv(project_dir, &config, &[])?;
    if let Some(dotenv) = managed.file.as_ref() {
        dotenv
            .validate_for_mutation()
            .with_context(|| crate::util::malformed_dotenv_message("status is indeterminate"))?;
    }
    let names: Vec<String> = managed
        .file
        .iter()
        .flat_map(DotenvFile::entries)
        .filter(|entry| PhantomToken::is_phantom_token(&entry.value))
        .map(|entry| entry.key.clone())
        .collect();
    let proxy_lock = super::proxy_lifecycle::inspect(config.local_project_id())?;

    if oneline {
        // Compact output for shell prompts
        let legacy_marker = match &legacy {
            super::legacy_proxy::LegacyState::Missing => "no legacy state",
            super::legacy_proxy::LegacyState::Authenticated(_) => {
                "authenticated legacy v0.7.3 state"
            }
            super::legacy_proxy::LegacyState::Unverified(_) => "unverified legacy v0.7.3 state",
            super::legacy_proxy::LegacyState::Unsafe(_) => "unsafe legacy v0.7.3 state",
        };
        writeln!(
            out,
            "{} managed placeholder{} · {} · {}",
            names.len(),
            if names.len() == 1 { "" } else { "s" },
            match proxy_lock {
                super::proxy_lifecycle::ProxyLockState::Held =>
                    "lifecycle lock held (listener not authenticated)",
                super::proxy_lifecycle::ProxyLockState::Missing
                | super::proxy_lifecycle::ProxyLockState::Available => "no lifecycle lock held",
            },
            legacy_marker
        )?;
        return Ok(());
    }

    writeln!(out, "{}", "Phantom Status".bold().underline())?;
    writeln!(out)?;
    writeln!(
        out,
        "  Project ID:  {}",
        config.portable_project_id().dimmed()
    )?;
    writeln!(
        out,
        "  Vault:       {}",
        "not opened by read-only status".dimmed()
    )?;
    if let Some(notice) = phantom_vault::locked_file_vault_notice(config.local_project_id()) {
        writeln!(out, "  {} {}", "warn".yellow().bold(), notice)?;
    }
    writeln!(
        out,
        "  Managed placeholders: {}",
        names.len().to_string().green().bold()
    )?;
    writeln!(out,
        "  Proxy:       {}",
        match proxy_lock {
            super::proxy_lifecycle::ProxyLockState::Held =>
                "machine-local lifecycle lock held; this does not authenticate or identify a listener".yellow(),
            super::proxy_lifecycle::ProxyLockState::Missing =>
                "no machine-local lifecycle lock record (status did not create one)".dimmed(),
            super::proxy_lifecycle::ProxyLockState::Available =>
                "machine-local lifecycle lock is not held".dimmed(),
        }
    )?;

    match legacy {
        super::legacy_proxy::LegacyState::Missing => {}
        super::legacy_proxy::LegacyState::Authenticated(proxy) => writeln!(out,
            "  Legacy:      authenticated v0.7.3 proxy record for PID {}; run `phantom stop` in a trusted terminal",
            proxy.pid
        )?,
        super::legacy_proxy::LegacyState::Unverified(proxy) => writeln!(out,
            "  Legacy:      unverified/stale-or-reused v0.7.3 record for PID {}; left untouched",
            proxy.pid
        )?,
        super::legacy_proxy::LegacyState::Unsafe(error) => writeln!(out,
            "  Legacy:      unsafe or malformed .phantom.pid; left untouched ({error})"
        )?,
    }

    if !names.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "  {}",
            "Managed dotenv placeholders (vault not inspected):".dimmed()
        )?;
        for name in &names {
            writeln!(out, "    {} {}", "-".dimmed(), name)?;
        }
    }

    let proxy_services = config.proxy_services();
    let conn_services = config.connection_string_services();

    writeln!(out)?;
    writeln!(out, "  {}", "Service mappings:".dimmed())?;
    for (name, svc) in &proxy_services {
        writeln!(
            out,
            "    {} {} -> {}",
            "-".dimmed(),
            name.cyan(),
            svc.pattern.as_deref().unwrap_or("n/a")
        )?;
    }
    for (name, _svc) in &conn_services {
        writeln!(
            out,
            "    {} {} ({})",
            "-".dimmed(),
            name.cyan(),
            "blocked for agentic execution; protocol-aware broker required".yellow()
        )?;
    }

    Ok(())
}

/// An observation contract, not an authorization or vault-health result.
/// Only fixed vocabulary and counts may cross this boundary; config values,
/// managed dotenv contents, and arbitrary filesystem errors stay local.
///
/// Contract: docs/hub-status-contract.md. `kind` is the schema id a consumer
/// checks before `schema_version`, matching `phantom.agent.preflight`.
#[derive(Serialize)]
struct MetadataStatus {
    #[serde(rename = "schemaVersion")]
    schema_version_camel: u8,
    schema_version: u8,
    kind: &'static str,
    initialized: bool,
    inspection: &'static str,
    managed_dotenv: DotenvStatus,
    vault: VaultStatus,
    proxy: ProxyStatus,
    issues: Vec<StatusIssue>,
}

#[derive(Serialize)]
struct VaultStatus {
    inspected: bool,
}

#[derive(Serialize)]
struct DotenvStatus {
    inspected: bool,
}

#[derive(Serialize)]
struct ProxyStatus {
    lifecycle_lock: LifecycleLock,
    listener_authenticated: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum LifecycleLock {
    NotInspected,
    Missing,
    Available,
    Held,
    Unknown,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum StatusIssue {
    ConfigMissing,
    ConfigUnreadable,
    ConfigInvalid,
    ProxyLockUnavailable,
}

fn metadata_status(project_dir: &Path) -> MetadataStatus {
    let mut report = MetadataStatus {
        schema_version_camel: 1,
        schema_version: 1,
        kind: "phantom.status",
        initialized: false,
        inspection: "metadata-only",
        managed_dotenv: DotenvStatus { inspected: false },
        vault: VaultStatus { inspected: false },
        proxy: ProxyStatus {
            lifecycle_lock: LifecycleLock::NotInspected,
            listener_authenticated: false,
        },
        issues: Vec::new(),
    };
    let config_path = project_dir.join(".phantom.toml");
    // Unlike the legacy human status path, never follow a config symlink or
    // open legacy proxy state (which contains a bearer and contacts a listener).
    let bytes = match phantom_core::fs::read_regular_file(&config_path) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            report.issues.push(StatusIssue::ConfigMissing);
            return report;
        }
        Err(_) => {
            report.issues.push(StatusIssue::ConfigUnreadable);
            return report;
        }
    };
    let config = match PhantomConfig::load_from_bytes(&config_path, &bytes) {
        Ok(config) => config,
        Err(_) => {
            report.issues.push(StatusIssue::ConfigInvalid);
            return report;
        }
    };
    // `initialized` means valid readable configuration only. It does not
    // imply that the vault is accessible or any requested action is allowed.
    report.initialized = true;

    report.proxy.lifecycle_lock = match super::proxy_lifecycle::inspect(config.local_project_id()) {
        Ok(super::proxy_lifecycle::ProxyLockState::Missing) => LifecycleLock::Missing,
        Ok(super::proxy_lifecycle::ProxyLockState::Available) => LifecycleLock::Available,
        Ok(super::proxy_lifecycle::ProxyLockState::Held) => LifecycleLock::Held,
        Err(_) => {
            report.issues.push(StatusIssue::ProxyLockUnavailable);
            LifecycleLock::Unknown
        }
    };
    report
}

#[cfg(test)]
mod tests {
    /// Every report state carries the same schema id: it is set once before
    /// the first early return, so missing, unreadable, invalid and valid
    /// configurations all identify as `phantom.status`.
    #[test]
    fn every_report_carries_the_phantom_status_schema_id() {
        let project = tempfile::tempdir().unwrap();
        for (configured, initialized) in [(false, false), (true, true)] {
            if configured {
                phantom_core::config::PhantomConfig::new_with_defaults(
                    "status-kind-fixture".into(),
                )
                .save(&project.path().join(".phantom.toml"))
                .unwrap();
            }
            let report = serde_json::to_value(super::metadata_status(project.path())).unwrap();
            assert_eq!(report["kind"], "phantom.status");
            assert_eq!(report["schemaVersion"], 1);
            assert_eq!(report["schema_version"], report["schemaVersion"]);
            assert_eq!(report["initialized"], initialized);
        }
    }

    /// A dotenv that does not parse stops status with the line to fix and
    /// the repair, and never echoes the offending text.
    #[test]
    fn malformed_dotenv_names_the_line_and_the_fix() {
        let project = tempfile::tempdir().unwrap();
        phantom_core::config::PhantomConfig::new_with_defaults("status-malformed".into())
            .save(&project.path().join(".phantom.toml"))
            .unwrap();
        std::fs::write(
            project.path().join(".env"),
            "OK=1\nnot-a-pair canary-text\n",
        )
        .unwrap();

        let error = super::write_human(project.path(), false, &mut Vec::new()).unwrap_err();
        let text = format!("{error:#}");

        assert!(
            text.starts_with("Managed dotenv is malformed; status is indeterminate. "),
            "{text}"
        );
        assert!(text.contains(crate::util::DOTENV_LINE_FIX), "{text}");
        assert!(text.contains("`phantom doctor`"), "{text}");
        assert!(text.contains("line 2"), "{text}");
        assert!(!text.contains("canary-text"), "{text}");
    }

    #[test]
    fn status_source_never_constructs_or_lists_a_vault() {
        let source = include_str!("status.rs");
        let constructor = ["try", "_create_vault"].concat();
        let listing = ["vault", ".list"].concat();
        assert!(!source.contains(&constructor));
        assert!(!source.contains(&listing));
        assert!(source.contains("not opened by read-only status"));
    }

    #[test]
    fn status_mapping_source_does_not_format_the_secret_key_field() {
        let source = include_str!("status.rs");
        let mappings = source.split("Service mappings:").nth(1).unwrap();
        let implementation = mappings.split("#[cfg(test)]").next().unwrap();
        assert!(!implementation.contains("svc.secret_key"));
    }
}

/// The human and `--oneline` views, driven through the same entry point the
/// command uses, against a project and machine home that hold only fixtures.
#[cfg(all(test, unix))]
mod human_view_tests {
    use crate::util::test_seam::{tree_snapshot, EnvRestore};
    use phantom_core::config::PhantomConfig;
    use phantom_core::token::PhantomToken;
    use std::path::PathBuf;

    const PLAIN_VALUE: &str = "plain-fixture-value-not-a-placeholder";

    /// A project directory beside an isolated machine home. Fields drop in
    /// order, so the environment is restored before its lock is released.
    struct Fixture {
        project: PathBuf,
        root: PathBuf,
        _restore: EnvRestore,
        _guard: phantom_core::ProcessEnvGuard,
        _dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let guard = crate::test_support::env_lock();
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let project = root.join("project");
            std::fs::create_dir(&project).unwrap();
            std::fs::create_dir(root.join("home")).unwrap();
            let restore = EnvRestore::apply(&root.join("home"));
            Fixture {
                project,
                root,
                _restore: restore,
                _guard: guard,
                _dir: dir,
            }
        }

        fn initialized(dotenv: Option<&str>) -> Self {
            let fixture = Self::new();
            PhantomConfig::new_with_defaults(PhantomConfig::project_id_from_path(&fixture.project))
                .save(&fixture.project.join(".phantom.toml"))
                .unwrap();
            if let Some(dotenv) = dotenv {
                std::fs::write(fixture.project.join(".env"), dotenv).unwrap();
            }
            fixture
        }

        /// What the command prints, without terminal styling.
        fn view(&self, oneline: bool) -> anyhow::Result<String> {
            let mut out = Vec::new();
            super::write_human(&self.project, oneline, &mut out)?;
            let mut text = String::new();
            let mut rest = String::from_utf8(out).unwrap();
            while let Some(start) = rest.find('\u{1b}') {
                text.push_str(&rest[..start]);
                let end = rest[start..].find('m').expect("a complete SGR sequence");
                rest = rest[start + end + 1..].to_string();
            }
            text.push_str(&rest);
            Ok(text)
        }
    }

    fn placeholder() -> String {
        PhantomToken::generate().as_str().to_owned()
    }

    #[test]
    fn an_uninitialized_directory_is_named_with_the_next_step_and_left_untouched() {
        let fixture = Fixture::new();
        let before = tree_snapshot(&fixture.root);

        assert_eq!(fixture.view(true).unwrap(), "not initialized\n");
        let human = fixture.view(false).unwrap();
        assert!(human.contains("Not initialized"), "{human}");
        assert!(human.contains("phantom init"), "{human}");
        assert!(
            human.contains(&fixture.project.display().to_string()),
            "{human}"
        );

        assert_eq!(before, tree_snapshot(&fixture.root));
    }

    #[test]
    fn only_placeholders_are_counted_and_named_and_no_value_is_printed() {
        let (first, second) = (placeholder(), placeholder());
        let fixture = Fixture::initialized(Some(&format!(
            "OPENAI_API_KEY={first}\nPORT=3000\nUNPROTECTED_API_KEY={PLAIN_VALUE}\nSTRIPE_SECRET_KEY={second}\n"
        )));
        let before = tree_snapshot(&fixture.root);

        assert_eq!(
            fixture.view(true).unwrap(),
            "2 managed placeholders · no lifecycle lock held · no legacy state\n"
        );
        let human = fixture.view(false).unwrap();
        assert!(human.contains("Managed placeholders: 2"), "{human}");
        let listed = human
            .split("Managed dotenv placeholders (vault not inspected):")
            .nth(1)
            .expect("the placeholder list")
            .split("Service mappings:")
            .next()
            .unwrap();
        assert_eq!(
            listed.split_whitespace().collect::<Vec<_>>(),
            ["-", "OPENAI_API_KEY", "-", "STRIPE_SECRET_KEY"],
            "{human}"
        );
        // An entry that still holds a real value is not reported as managed,
        // and neither a placeholder nor a value reaches the output.
        assert!(!human.contains("UNPROTECTED_API_KEY"), "{human}");
        for hidden in [first.as_str(), second.as_str(), PLAIN_VALUE, "phm_"] {
            assert!(!human.contains(hidden), "status printed a dotenv value");
        }
        assert!(human.contains("not opened by read-only status"), "{human}");

        // Read-only: no vault, lock record or app-data directory appears.
        assert_eq!(before, tree_snapshot(&fixture.root));
    }

    #[test]
    fn the_oneline_count_reads_as_singular_for_one_and_zero_without_a_dotenv() {
        let one = Fixture::initialized(Some(&format!("OPENAI_API_KEY={}\n", placeholder())));
        assert_eq!(
            one.view(true).unwrap(),
            "1 managed placeholder · no lifecycle lock held · no legacy state\n"
        );
        drop(one);

        let none = Fixture::initialized(None);
        assert_eq!(
            none.view(true).unwrap(),
            "0 managed placeholders · no lifecycle lock held · no legacy state\n"
        );
        let human = none.view(false).unwrap();
        assert!(human.contains("Managed placeholders: 0"), "{human}");
        assert!(!human.contains("Managed dotenv placeholders"), "{human}");
    }

    #[test]
    fn a_malformed_dotenv_is_an_error_instead_of_a_count() {
        let fixture = Fixture::initialized(Some(&format!(
            "OPENAI_API_KEY={}\nexport BROKEN KEY={PLAIN_VALUE}\n",
            placeholder()
        )));
        for oneline in [true, false] {
            let error = fixture.view(oneline).expect_err("a malformed dotenv");
            let message = format!("{error:#}");
            assert!(message.contains("status is indeterminate"), "{message}");
            assert!(!message.contains(PLAIN_VALUE), "{message}");
        }
    }

    #[test]
    fn a_held_lifecycle_lock_never_claims_an_authenticated_listener() {
        let fixture = Fixture::initialized(None);
        let config = PhantomConfig::load(&fixture.project.join(".phantom.toml")).unwrap();
        let lock = crate::commands::proxy_lifecycle::try_acquire(config.local_project_id())
            .unwrap()
            .expect("the first holder acquires the lock");

        let oneline = fixture.view(true).unwrap();
        assert!(
            oneline.contains("lifecycle lock held (listener not authenticated)"),
            "{oneline}"
        );
        let human = fixture.view(false).unwrap();
        assert!(
            human.contains("this does not authenticate or identify a listener"),
            "{human}"
        );

        drop(lock);
        assert!(fixture
            .view(true)
            .unwrap()
            .contains("no lifecycle lock held"));
        let human = fixture.view(false).unwrap();
        assert!(human.contains("lifecycle lock is not held"), "{human}");
    }

    #[test]
    fn an_unreadable_legacy_record_is_reported_and_left_in_place() {
        let fixture = Fixture::initialized(None);
        let record = fixture.project.join(".phantom.pid");
        std::fs::write(&record, b"not a v0.7.3 proxy record").unwrap();

        assert!(fixture
            .view(true)
            .unwrap()
            .ends_with("· unsafe legacy v0.7.3 state\n"));
        let human = fixture.view(false).unwrap();
        assert!(human.contains("Legacy:"), "{human}");
        assert!(human.contains("left untouched"), "{human}");
        assert_eq!(
            std::fs::read(&record).unwrap(),
            b"not a v0.7.3 proxy record"
        );
    }

    #[test]
    fn service_mappings_name_routes_without_their_secret_key_names() {
        let fixture = Fixture::initialized(None);
        let human = fixture.view(false).unwrap();
        let mappings = human
            .split("Service mappings:")
            .nth(1)
            .expect("the mappings section");
        assert!(mappings.contains("openai -> api.openai.com"), "{human}");
        assert!(
            mappings.contains(
                "database (blocked for agentic execution; protocol-aware broker required)"
            ),
            "{human}"
        );
        for key in ["OPENAI_API_KEY", "DATABASE_URL"] {
            assert!(!human.contains(key), "{human}");
        }
    }
}
