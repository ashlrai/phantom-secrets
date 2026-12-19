use anyhow::{Context, Result};
use phantom_core::digest::sha256_hex;
use phantom_core::{config::PhantomConfig, dotenv::DotenvFile, token::TokenMap};
use phantom_vault::{InitFile, InitSecret, VaultBackend};
use rand::RngCore;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

/// Public output of secret generation. Never includes a value or mapping.
///
/// `durability_verified` and `warnings` are skipped by the default serializer
/// so the non-JSON CLI line and the MCP text receipt stay `name` and
/// `fingerprint`. `phantom add --generate --json` copies them into `add.v1`.
#[derive(serde::Serialize)]
pub struct GenerationReceipt {
    pub name: String,
    pub fingerprint: String,
    #[serde(skip)]
    pub durability_verified: bool,
    #[serde(skip)]
    pub warnings: Vec<String>,
}

/// `add.v1` body before the schema stamp. Carries the commit's durability
/// signal that stderr no longer repeats in JSON mode.
pub fn add_v1_body(receipt: &GenerationReceipt) -> serde_json::Value {
    serde_json::json!({
        "name": receipt.name,
        "fingerprint": receipt.fingerprint,
        "durability_verified": receipt.durability_verified,
        "warnings": receipt.warnings,
    })
}

/// Create only, using exact-before config, dotenv and vault CAS in one transaction.
/// Callers enforce their CLI inventory / MCP effect and approval boundaries first.
pub fn generate_secret(
    project: &Path,
    vault: &dyn VaultBackend,
    config_before: &[u8],
    name: &str,
) -> Result<GenerationReceipt> {
    anyhow::ensure!(
        phantom_core::dotenv::is_canonical_env_name(name),
        "Invalid secret name"
    );
    let config_path = project.join(".phantom.toml");
    let mut config = PhantomConfig::load_from_bytes(&config_path, config_before)?;
    let names = vault.list()?;
    anyhow::ensure!(
        !names.iter().any(|held| held == name),
        "Secret name already protected; refusing replacement"
    );
    let resolved = phantom_core::managed_dotenv::resolve_dotenv(project, &config, &names)?;
    let before = phantom_core::fs::read_regular_file(&resolved.path)?;
    let source = Zeroizing::new(
        String::from_utf8(before.clone().unwrap_or_default())
            .context("Managed dotenv is not UTF-8; re-save it as UTF-8, then retry")?,
    );
    let dotenv = DotenvFile::parse_str(&source);
    dotenv.validate_for_mutation()?;
    // Refuse unmanaged ownership as well; generation must never overwrite it.
    anyhow::ensure!(
        !dotenv.entries().iter().any(|entry| entry.key == name),
        "Secret name already present in managed dotenv; refusing replacement"
    );
    let mut mappings = TokenMap::new();
    mappings.insert(name.to_owned());
    let (after, mut originals) = dotenv.upsert_with_phantoms(&mappings)?;
    for value in originals.values_mut() {
        value.zeroize();
    }
    anyhow::ensure!(
        !config.phantom.secrets.contains_key(name),
        "Secret name already has lifecycle ownership; refusing replacement"
    );
    let config_after = if config.phantom.dotenv_path.is_none() && names.is_empty() {
        config.phantom.dotenv_path = Some(phantom_core::managed_dotenv::dotenv_basename(
            project,
            &resolved.path,
        )?);
        toml::to_string_pretty(&config)?.into_bytes()
    } else {
        config_before.to_vec()
    };
    let mut entropy = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(entropy.as_mut())
        .map_err(|_| anyhow::anyhow!("OS random source unavailable; nothing stored"))?;
    let value = Zeroizing::new(hex::encode(entropy.as_ref()));
    let fingerprint = format!("sha256:{}", sha256_hex(value.as_bytes()));
    let committed = phantom_vault::commit_init(
        project,
        vault,
        vec![InitSecret::replace_if_unchanged(
            name,
            None::<String>,
            value.as_str(),
        )],
        vec![
            InitFile::replace_if_unchanged(
                &config_path,
                Some(config_before.to_vec()),
                config_after,
            ),
            InitFile::replace_if_unchanged(&resolved.path, before, after.into_bytes())
                .commit_last(),
        ],
    )?;
    Ok(receipt_from_commit(name, fingerprint, &committed))
}

pub(crate) fn receipt_from_commit(
    name: &str,
    fingerprint: String,
    committed: &phantom_vault::InitReceipt,
) -> GenerationReceipt {
    GenerationReceipt {
        name: name.to_owned(),
        fingerprint,
        durability_verified: committed.namespace_durability_verified,
        warnings: committed.durability_warnings(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_vault::file::FileVault;

    #[test]
    fn receipt_has_no_value_and_matches_stored_random_secret() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().canonicalize().unwrap();
        let path = project.join(".phantom.toml");
        PhantomConfig::new_with_defaults("generation-test".to_owned())
            .save(&path)
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let vault = FileVault::new(
            &project,
            "generation-test",
            "test-only-passphrase".to_owned(),
        )
        .unwrap();
        let first = generate_secret(&project, &vault, &before, "GENERATED_KEY").unwrap();
        let value = vault.retrieve("GENERATED_KEY").unwrap();
        assert_eq!(value.len(), 64);
        assert!(value.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let output = serde_json::to_string(&first).unwrap();
        assert!(
            !output.contains(value.as_str()),
            "receipt leaked generated value"
        );
        assert!(!output.contains("phm_"), "receipt leaked mapping");
        assert_eq!(
            first.fingerprint,
            format!("sha256:{}", sha256_hex(value.as_bytes()))
        );
        let after = std::fs::read(&path).unwrap();
        assert!(generate_secret(&project, &vault, &after, "GENERATED_KEY").is_err());
        assert!(vault.retrieve("GENERATED_KEY").unwrap().as_str() == value.as_str());
        let second = generate_secret(&project, &vault, &after, "SECOND_KEY").unwrap();
        assert_ne!(first.fingerprint, second.fingerprint);
        assert_eq!(first.durability_verified, cfg!(unix));
        let expected_warnings = if cfg!(unix) {
            vec![]
        } else {
            vec![phantom_vault::NAMESPACE_DURABILITY_WARNING.to_string()]
        };
        assert_eq!(first.warnings, expected_warnings);
    }

    /// The generation refusals that fire before any store name the fix or the
    /// retry, matching the CLI's actionable-error contract.
    #[test]
    fn generation_failures_name_the_fix() {
        let source = include_str!("generate.rs");
        assert!(source.contains("re-save it as UTF-8, then retry"));
        assert!(source.contains("nothing stored"));
    }

    #[test]
    fn json_add_keeps_uncertain_and_verified_durability() {
        let warning = phantom_vault::NAMESPACE_DURABILITY_WARNING.to_string();
        let uncertain = receipt_from_commit(
            "PEAR",
            "sha256:ab".to_string(),
            &phantom_vault::InitReceipt {
                secret_names: vec!["PEAR".to_string()],
                file_paths: Vec::new(),
                namespace_durability_verified: false,
            },
        );
        assert!(!uncertain.durability_verified);
        assert_eq!(uncertain.warnings, vec![warning]);
        let body = add_v1_body(&uncertain);
        assert_eq!(body["durability_verified"], false);
        assert!(!body["warnings"].as_array().unwrap().is_empty());
        assert!(!body.to_string().contains("phm_"));

        let verified = receipt_from_commit(
            "PEAR",
            "sha256:ab".to_string(),
            &phantom_vault::InitReceipt {
                secret_names: vec!["PEAR".to_string()],
                file_paths: Vec::new(),
                namespace_durability_verified: true,
            },
        );
        assert!(verified.durability_verified);
        assert!(verified.warnings.is_empty());
        let body = add_v1_body(&verified);
        assert_eq!(body["durability_verified"], true);
        assert!(body["warnings"].as_array().unwrap().is_empty());
    }

    fn fresh_project() -> (tempfile::TempDir, std::path::PathBuf, FileVault, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().canonicalize().unwrap();
        let path = project.join(".phantom.toml");
        PhantomConfig::new_with_defaults("generation-test".to_owned())
            .save(&path)
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let vault = FileVault::new(
            &project,
            "generation-test",
            "test-only-passphrase".to_owned(),
        )
        .unwrap();
        (dir, project, vault, before)
    }

    /// Names reach this function from `phantom add --generate` and from an
    /// MCP client. Only shell-safe identifiers are accepted, and a refusal
    /// creates no vault entry, no dotenv file and no config change.
    #[test]
    fn only_identifier_names_are_accepted_and_refusals_touch_nothing() {
        let (_dir, project, vault, before) = fresh_project();
        for name in [
            "",
            "1KEY",
            "KEY-NAME",
            "KEY NAME",
            "KEY=VALUE",
            "KEY\nOTHER",
            "K\u{c9}Y",
            "$KEY",
            "export KEY",
        ] {
            let Err(error) = generate_secret(&project, &vault, &before, name) else {
                panic!("accepted invalid name {name:?}");
            };
            assert_eq!(error.to_string(), "Invalid secret name", "{name:?}");
        }
        assert!(vault.list().unwrap().is_empty());
        assert!(!project.join(".env").exists());
        assert_eq!(
            std::fs::read(project.join(".phantom.toml")).unwrap(),
            before
        );

        for name in ["_PRIVATE", "lower_case", "K", "KEY_2"] {
            // Each call passes the config bytes as they stand now.
            let current = std::fs::read(project.join(".phantom.toml")).unwrap();
            generate_secret(&project, &vault, &current, name)
                .unwrap_or_else(|error| panic!("{name:?}: {error:#}"));
        }
        assert_eq!(vault.list().unwrap().len(), 4);
    }

    /// The dotenv gets a phantom token (never the value), existing lines are
    /// kept, and only the first protected secret records the dotenv in config.
    #[test]
    fn generation_writes_a_token_line_and_records_the_dotenv_once() {
        let (_dir, project, vault, before) = fresh_project();
        std::fs::write(project.join(".env"), "PORT=3000\n").unwrap();

        generate_secret(&project, &vault, &before, "FIRST_KEY").unwrap();
        let config_after = std::fs::read(project.join(".phantom.toml")).unwrap();
        let config =
            PhantomConfig::load_from_bytes(&project.join(".phantom.toml"), &config_after).unwrap();
        assert_eq!(config.phantom.dotenv_path.as_deref(), Some(".env"));

        let dotenv = std::fs::read_to_string(project.join(".env")).unwrap();
        assert!(dotenv.contains("PORT=3000\n"), "existing entry was lost");
        let value = vault.retrieve("FIRST_KEY").unwrap();
        assert!(!dotenv.contains(value.as_str()), "dotenv holds the value");
        let token = dotenv
            .lines()
            .find_map(|line| line.strip_prefix("FIRST_KEY="))
            .expect("missing FIRST_KEY line");
        assert!(
            token.starts_with("phm_") && token.len() == 68,
            "invalid mapping"
        );

        // A second secret leaves the config bytes exactly as they were.
        generate_secret(&project, &vault, &config_after, "SECOND_KEY").unwrap();
        assert_eq!(
            std::fs::read(project.join(".phantom.toml")).unwrap(),
            config_after
        );
        let mut names = vault.list().unwrap();
        names.sort();
        assert_eq!(names, ["FIRST_KEY", "SECOND_KEY"]);
    }

    #[test]
    fn rejects_invalid_dotenv_ownership_and_config_drift_without_storing() {
        for content in ["BROKEN\n", "NEW_KEY=owned\n", ""] {
            let dir = tempfile::tempdir().unwrap();
            let project = dir.path().canonicalize().unwrap();
            let path = project.join(".phantom.toml");
            PhantomConfig::new_with_defaults("generation-test".to_owned())
                .save(&path)
                .unwrap();
            let before = std::fs::read(&path).unwrap();
            let vault = FileVault::new(
                &project,
                "generation-test",
                "test-only-passphrase".to_owned(),
            )
            .unwrap();
            std::fs::write(project.join(".env"), content).unwrap();
            if content.is_empty() {
                std::fs::write(&path, b"# drift\n").unwrap();
            }
            assert!(generate_secret(&project, &vault, &before, "NEW_KEY").is_err());
            assert!(vault.list().unwrap().is_empty());
            assert_eq!(
                std::fs::read_to_string(project.join(".env")).unwrap(),
                content
            );
        }
    }
}
