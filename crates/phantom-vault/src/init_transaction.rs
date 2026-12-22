//! Recoverable initialization across vault entries and project files.
//!
//! Initialization cannot rely on a sequence of independent `store` and
//! `write` calls: a later failure would otherwise leave an environment file
//! tokenized without its vault entries, or overwrite an existing credential.
//! This module snapshots every target in memory, uses atomic file replacement,
//! verifies before-images immediately before and after writes, and restores only
//! state identified by this transaction's exact effect receipts. The project
//! lock retains the canonical project root and every payload ancestor from
//! snapshot through commit or rollback, so renaming the ambient project path
//! cannot redirect an effect. An uncooperative same-user process can still race
//! a final leaf between verification and rename; post-write verification and
//! explicit committed-effect receipts fail closed but are not an OS-level
//! filesystem CAS. Secret values are never serialized or formatted.

use crate::{
    acquire_project_transaction_lock, acquire_project_transaction_locks, MetadataCas,
    ProjectTransactionLock, ProjectTransactionLockPair, SecretMetadata, VaultBackend,
};
use phantom_core::error::PhantomError;
use phantom_core::fs::{
    AnchoredCreatedDirectory, AnchoredDirectoryCreation, AnchoredEffect, AnchoredFilePermissions,
    AnchoredRead, AnchoredTarget, FileIdentity, TrustedAnchor,
};
use phantom_core::validator::ValidationMetadata;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub struct InitSecret {
    name: String,
    replacement: Option<Zeroizing<String>>,
    expected_before: Option<Option<Zeroizing<String>>>,
    inherited_protection: Option<InheritedProtection>,
}

/// The lifecycle metadata a duplicated value carries over from its source
/// entry, so a copy is never less protected than the entry it duplicates.
///
/// Every field of [`SecretMetadata`] gates behavior and is inherited:
/// - `created_at` / `rotated_at`: the rotation age `enforce_rotation_on_access`
///   measures; a fresh stamp would restart that clock.
/// - `expires_at`: the deadline `phantom expiry enforce` fails closed on and
///   `phantom_apply_expiry_policy` demotes at; dropping it would make an
///   expired credential look unbounded.
/// - `rotation_policy`: the TTL that recomputes `expires_at` after a rotation;
///   dropping it would let the copy drift off its expiry schedule.
/// - `vault_mode`: a `ReadOnly` source is refused by
///   `retrieve_for_injection`; a `ReadWrite` copy would bypass that demotion.
///
/// Validation metadata (the last provider check verdict) is deliberately not
/// inherited: it is an observation about a past check, not a protection, and
/// the destination starts as never-checked like any new entry.
///
/// The caller reads the source metadata before the transaction starts, so the
/// source can be demoted, given an expiry, or rotated before the copy commits.
/// The protection therefore stays bound to its source entry: the transaction
/// requires the source to still hold the copied value and exactly
/// `source_metadata` at preflight, again atomically with the destination's
/// metadata write when both live in one vault, and once more after every vault
/// write before the final file commit. Any drift refuses the copy and rolls
/// the destination back.
#[derive(Debug, Clone, PartialEq)]
struct InheritedProtection {
    source_name: String,
    source_metadata: Option<SecretMetadata>,
    inherited: SecretMetadata,
}

impl InheritedProtection {
    fn from_source(source_name: String, source: Option<&SecretMetadata>) -> Self {
        // Destructure exhaustively so a new `SecretMetadata` field fails to
        // compile here until someone decides whether a copy inherits it.
        let SecretMetadata {
            created_at,
            rotated_at,
            expires_at,
            rotation_policy,
            vault_mode,
        } = source.cloned().unwrap_or_default();
        Self {
            source_name,
            source_metadata: source.cloned(),
            inherited: SecretMetadata {
                created_at,
                rotated_at,
                expires_at,
                rotation_policy,
                vault_mode,
            },
        }
    }
}

impl InitSecret {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            replacement: Some(Zeroizing::new(value.into())),
            expected_before: None,
            inherited_protection: None,
        }
    }

    /// Require the destination to still match an exact before-image.
    ///
    /// `None` means the secret must still be absent. This is used by import
    /// and pull transactions so an uncooperative concurrent writer cannot turn
    /// a previously reviewed create into an overwrite.
    pub fn replace_if_unchanged(
        name: impl Into<String>,
        expected_before: Option<impl Into<String>>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            replacement: Some(Zeroizing::new(value.into())),
            expected_before: Some(expected_before.map(|value| Zeroizing::new(value.into()))),
            inherited_protection: None,
        }
    }

    /// Delete an existing entry only while its value still equals the exact
    /// before-image. The backend CAS also removes its lifecycle and validation
    /// metadata in the same encrypted-vault/keychain transaction.
    pub fn delete_if_unchanged(
        name: impl Into<String>,
        expected_before: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            replacement: None,
            expected_before: Some(Some(Zeroizing::new(expected_before.into()))),
            inherited_protection: None,
        }
    }

    /// Give a newly created entry the lifecycle metadata of the entry
    /// `source_name` it copies, instead of the backend's fresh "stored now",
    /// read-write defaults: the rotation age (`created_at`, `rotated_at`),
    /// `expires_at`, `rotation_policy` and `vault_mode` become the source's,
    /// written by compare-and-swap inside the same transaction, so a copy is
    /// never less protected than its source. A source without metadata leaves
    /// the destination with no known age, which the rotation gate refuses for
    /// an enforced secret. Only valid on a create; the transaction refuses it
    /// for an existing destination.
    ///
    /// `source` is the metadata the caller read before the value. The
    /// transaction binds the copy to it: the source entry (in the destination
    /// vault, or in the vault passed to [`commit_init_with_source_vault`])
    /// must still hold this entry's value and exactly `source` metadata at
    /// preflight and at commit, or the copy is refused with
    /// [`InitTransactionError::SourceChanged`] and rolled back.
    pub fn inheriting_source_protection(
        mut self,
        source_name: impl Into<String>,
        source: Option<&SecretMetadata>,
    ) -> Self {
        self.inherited_protection =
            Some(InheritedProtection::from_source(source_name.into(), source));
        self
    }
}

impl fmt::Debug for InitSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InitSecret")
            .field("name", &self.name)
            .field("replacement", &"[REDACTED]")
            .finish()
    }
}

pub struct InitFile {
    path: PathBuf,
    content: Zeroizing<Vec<u8>>,
    expected_before: Option<Option<Zeroizing<Vec<u8>>>>,
    expected_identity: Option<FileIdentity>,
    expected_permissions: Option<AnchoredFilePermissions>,
    executable: bool,
    commit_last: bool,
}

impl InitFile {
    /// Path this plan would write. The bytes stay private so a preview cannot
    /// print file contents.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn replace(path: impl Into<PathBuf>, content: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            content: Zeroizing::new(content.into()),
            expected_before: None,
            expected_identity: None,
            expected_permissions: None,
            executable: false,
            commit_last: false,
        }
    }

    /// Require the file to still match an exact before-image before writing.
    ///
    /// `None` means the path must still be absent. Symlinks and non-regular
    /// files are rejected independently by the transaction preflight.
    pub fn replace_if_unchanged(
        path: impl Into<PathBuf>,
        expected_before: Option<impl Into<Vec<u8>>>,
        content: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            path: path.into(),
            content: Zeroizing::new(content.into()),
            expected_before: Some(expected_before.map(|value| Zeroizing::new(value.into()))),
            expected_identity: None,
            expected_permissions: None,
            executable: false,
            commit_last: false,
        }
    }

    /// Require the target to still be the exact regular-file snapshot retained
    /// by the caller before writing.
    ///
    /// Unlike [`Self::replace_if_unchanged`], an existing before-image binds
    /// file identity and permissions as well as bytes. A rename followed by a
    /// byte-identical decoy is therefore concurrent drift, not an admissible
    /// replacement target. `None` retains the existing exact-absence meaning.
    pub fn replace_if_exact_snapshot(
        path: impl Into<PathBuf>,
        expected_before: Option<&AnchoredRead>,
        content: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            path: path.into(),
            content: Zeroizing::new(content.into()),
            expected_before: Some(
                expected_before.map(|value| Zeroizing::new(value.bytes().to_vec())),
            ),
            expected_identity: expected_before.map(AnchoredRead::identity),
            expected_permissions: expected_before.map(AnchoredRead::permissions),
            executable: false,
            commit_last: false,
        }
    }

    pub fn executable(mut self, executable: bool) -> Self {
        self.executable = executable;
        self
    }

    /// Mark a file as the final commit point after every value-free file and
    /// vault entry is durable. The tokenized dotenv uses this so interruption
    /// before the last atomic rename always leaves retryable plaintext rather
    /// than unusable tokens.
    pub fn commit_last(mut self) -> Self {
        self.commit_last = true;
        self
    }
}

impl fmt::Debug for InitFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InitFile")
            .field("path", &self.path)
            .field("content", &"[REDACTED]")
            .field("executable", &self.executable)
            .field("commit_last", &self.commit_last)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReceipt {
    pub secret_names: Vec<String>,
    pub file_paths: Vec<PathBuf>,
    /// False when every namespace effect was exactly verified but this
    /// platform could not prove containing-directory crash durability.
    pub namespace_durability_verified: bool,
}

/// Stderr text for an unverified namespace commit. JSON receipts copy this
/// string into `warnings` instead of printing it again.
pub const NAMESPACE_DURABILITY_WARNING: &str =
    "warning: transaction namespace effects committed and were verified, but directory crash durability is not provable on this platform";

impl InitReceipt {
    /// Warning strings for a JSON receipt. Empty when durability was verified.
    pub fn durability_warnings(&self) -> Vec<String> {
        if self.namespace_durability_verified {
            Vec::new()
        } else {
            vec![NAMESPACE_DURABILITY_WARNING.to_string()]
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InitTransactionError {
    #[error("init preflight failed at {target}: {reason}. Nothing was changed; fix that target, then re-run the command (`phantom doctor` shows vault and config state).")]
    Preflight { target: String, reason: String },
    #[error("init state changed concurrently at {target}; no changes were committed. Another phantom process or an editor changed it: let that finish, then re-run the command.")]
    ConcurrentChange { target: String },
    #[error("copy source {source_name} changed after its value and protection were read (rotated, removed, demoted, or given a new expiry); no copy was committed, retry the copy")]
    SourceChanged { source_name: String },
    #[error("init commit failed at {target}: {reason}; all changes were restored. Fix the cause named, then re-run the command.")]
    Commit { target: String, reason: String },
    /// A copy source changed after the commit's first write and every change
    /// was restored. The message is the one [`Self::Commit`] carried for this
    /// case before it had its own variant.
    #[error("init commit failed at {target}: copy source {source_name} changed after its value and protection were read (rotated, removed, demoted, or given a new expiry); no copy was committed, retry the copy; all changes were restored")]
    SourceChangedDuringCommit { target: String, source_name: String },
    #[error("init commit failed at {target}, and rollback could not safely restore every target. Run `phantom doctor` to see which differ, fix or remove them, then re-run the command.")]
    RollbackIncomplete { target: String },
}

struct SecretSnapshot {
    name: String,
    before: Option<Zeroizing<String>>,
    metadata: Option<SecretMetadata>,
    validation: Option<ValidationMetadata>,
    after: Option<Zeroizing<String>>,
    inherited_protection: Option<InheritedProtection>,
    touched: bool,
}

struct FileSnapshot {
    path: PathBuf,
    target: Option<AnchoredTarget>,
    parent_anchor: Option<TrustedAnchor>,
    existing_parent_path: PathBuf,
    missing_parent_paths: Vec<PathBuf>,
    leaf: OsString,
    before: Option<AnchoredRead>,
    after: Zeroizing<Vec<u8>>,
    executable: bool,
    commit_last: bool,
    touched: bool,
    committed: Option<AnchoredRead>,
}

trait FileWriter {
    fn write(
        &self,
        target: &AnchoredTarget,
        expected: Option<&AnchoredRead>,
        content: &[u8],
        permissions: AnchoredFilePermissions,
    ) -> std::io::Result<AnchoredEffect<AnchoredRead>>;
}

struct AtomicFileWriter;

impl FileWriter for AtomicFileWriter {
    fn write(
        &self,
        target: &AnchoredTarget,
        expected: Option<&AnchoredRead>,
        content: &[u8],
        permissions: AnchoredFilePermissions,
    ) -> std::io::Result<AnchoredEffect<AnchoredRead>> {
        target.replace_if_exact_with_permissions(expected, content, permissions)
    }
}

/// Commit a complete initialization plan, restoring its exact before-images
/// on any observable failure. Vault entries use backend atomic CAS. Files use
/// the retained project capability plus identity-bound before/after
/// verification; rollback only restores a file while it still equals the
/// transaction's exact committed-effect receipt.
pub fn commit_init(
    project_dir: &Path,
    vault: &dyn VaultBackend,
    secrets: Vec<InitSecret>,
    files: Vec<InitFile>,
) -> Result<InitReceipt, InitTransactionError> {
    commit_init_with(project_dir, vault, secrets, files, &AtomicFileWriter)
}

/// [`commit_init`] for a copy whose source entries live in `source_vault`
/// (another project's vault) rather than in the destination `vault`.
///
/// `source_project_dir` is the project that owns `source_vault`. Its
/// transaction lock is held with the destination's for the whole commit, in
/// Phantom's global lock order (see [`acquire_project_transaction_locks`]),
/// so a cooperating writer on the source project cannot change the source
/// between the checks below or before the final file commit, and two copies
/// in opposite directions wait for each other instead of deadlocking. When
/// both directories are one canonical project the lock is taken once.
///
/// Every [`InitSecret::inheriting_source_protection`] source is still verified
/// in `source_vault` as defence in depth against writers that do not take the
/// project lock: its value and exact metadata at preflight, its metadata
/// right after the destination's inherited metadata is written, and both
/// again after every vault write and before the final file commit. A change
/// caught after the first write rolls the copy back and is reported as
/// [`InitTransactionError::SourceChangedDuringCommit`].
pub fn commit_init_with_source_vault(
    project_dir: &Path,
    vault: &dyn VaultBackend,
    source_project_dir: &Path,
    source_vault: &dyn VaultBackend,
    secrets: Vec<InitSecret>,
    files: Vec<InitFile>,
) -> Result<InitReceipt, InitTransactionError> {
    commit_init_with_identity(
        project_dir,
        None,
        vault,
        Some(CopySource {
            project_dir: source_project_dir,
            vault: source_vault,
        }),
        secrets,
        files,
        &AtomicFileWriter,
    )
}

/// The project a cross-project copy reads from, and its vault.
#[derive(Clone, Copy)]
struct CopySource<'a> {
    project_dir: &'a Path,
    vault: &'a dyn VaultBackend,
}

/// Commit an initialization plan only if the transaction lock retains the
/// exact project directory reviewed by the caller.
///
/// Vault construction may resolve machine-local authority before the project
/// lock is acquired. A same-path rename/replacement in that interval must not
/// redirect the reviewed plan to a byte-identical decoy. Identity is checked
/// immediately after lock acquisition and before vault or file state is read or
/// mutated.
pub fn commit_init_if_project_identity(
    project_dir: &Path,
    reviewed_project_identity: FileIdentity,
    vault: &dyn VaultBackend,
    secrets: Vec<InitSecret>,
    files: Vec<InitFile>,
) -> Result<InitReceipt, InitTransactionError> {
    commit_init_with_identity(
        project_dir,
        Some(reviewed_project_identity),
        vault,
        None,
        secrets,
        files,
        &AtomicFileWriter,
    )
}

fn commit_init_with(
    project_dir: &Path,
    vault: &dyn VaultBackend,
    secrets: Vec<InitSecret>,
    files: Vec<InitFile>,
    writer: &dyn FileWriter,
) -> Result<InitReceipt, InitTransactionError> {
    commit_init_with_identity(project_dir, None, vault, None, secrets, files, writer)
}

/// Where the sources of inherited protection live.
#[derive(Clone, Copy)]
enum SourceVault<'a> {
    /// The destination vault itself (an environment copy).
    Destination,
    /// Another project's vault (a cross-project copy).
    Separate(&'a dyn VaultBackend),
}

impl<'a> SourceVault<'a> {
    fn backend(self, destination: &'a dyn VaultBackend) -> &'a dyn VaultBackend {
        match self {
            Self::Destination => destination,
            Self::Separate(source) => source,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_init_with_identity(
    project_dir: &Path,
    reviewed_project_identity: Option<FileIdentity>,
    vault: &dyn VaultBackend,
    copy_source: Option<CopySource<'_>>,
    mut secrets: Vec<InitSecret>,
    mut files: Vec<InitFile>,
    writer: &dyn FileWriter,
) -> Result<InitReceipt, InitTransactionError> {
    // A cross-project copy also holds its source project's lock for the whole
    // commit, both taken in the global lock order.
    let transaction_locks = match copy_source {
        Some(source) => acquire_project_transaction_locks(project_dir, source.project_dir),
        None => {
            acquire_project_transaction_lock(project_dir).map(ProjectTransactionLockPair::single)
        }
    }
    .map_err(|error| InitTransactionError::Preflight {
        target: project_dir.display().to_string(),
        reason: format!("could not acquire project transaction lock: {error}"),
    })?;
    let transaction_lock = transaction_locks.primary();
    if reviewed_project_identity
        .is_some_and(|identity| transaction_lock.project_identity_at_acquisition() != identity)
    {
        return Err(InitTransactionError::Preflight {
            target: project_dir.display().to_string(),
            reason: "project root identity changed after initialization review".to_string(),
        });
    }
    let source_vault = copy_source.map_or(SourceVault::Destination, |source| {
        SourceVault::Separate(source.vault)
    });
    let mut names = BTreeSet::new();
    for secret in &secrets {
        if secret.name.is_empty() || !names.insert(secret.name.clone()) {
            return Err(InitTransactionError::Preflight {
                target: secret.name.clone(),
                reason: "secret names must be non-empty and unique".to_string(),
            });
        }
    }
    if matches!(source_vault, SourceVault::Destination) {
        // A source this transaction also writes could not be held to its
        // read-time state, so a copy of it is ambiguous.
        for secret in &secrets {
            if let Some(protection) = secret.inherited_protection.as_ref() {
                if protection.source_name.is_empty() || names.contains(&protection.source_name) {
                    return Err(InitTransactionError::Preflight {
                        target: secret.name.clone(),
                        reason:
                            "a copy source must be a distinct entry this transaction does not write"
                                .to_string(),
                    });
                }
            }
        }
    }
    let mut paths = BTreeSet::new();
    for file in &files {
        let relative = transaction_lock
            .relative_project_path(&file.path)
            .map_err(|error| InitTransactionError::Preflight {
                target: file.path.display().to_string(),
                reason: error.to_string(),
            })?;
        if !paths.insert(relative) {
            return Err(InitTransactionError::Preflight {
                target: file.path.display().to_string(),
                reason: "file targets must be unique".to_string(),
            });
        }
    }

    // Reject stale reviewed files before opening vault entries. Contending
    // init writers commonly share one reviewed file state; losers should not
    // hold the project lock while doing unnecessary vault reads.
    let mut file_snapshots = Vec::with_capacity(files.len());
    for file in files.drain(..) {
        file_snapshots.push(snapshot_file(transaction_lock, file)?);
    }

    let mut secret_snapshots = Vec::with_capacity(secrets.len());
    for secret in secrets.drain(..) {
        let existed = vault
            .exists(&secret.name)
            .map_err(|error| preflight_vault(&secret.name, error))?;
        let before = if existed {
            Some(
                vault
                    .retrieve(&secret.name)
                    .map_err(|error| preflight_vault(&secret.name, error))?,
            )
        } else {
            None
        };
        if let Some(expected_before) = secret.expected_before.as_ref() {
            let matches = before.as_ref().map(|value| value.as_str())
                == expected_before.as_ref().map(|value| value.as_str());
            if !matches {
                return Err(InitTransactionError::ConcurrentChange {
                    target: secret.name,
                });
            }
        }
        if secret.inherited_protection.is_some()
            && (before.is_some() || secret.replacement.is_none())
        {
            return Err(InitTransactionError::Preflight {
                target: secret.name,
                reason: "inherited source metadata applies only to a newly created entry"
                    .to_string(),
            });
        }
        if let (Some(protection), Some(value)) = (
            secret.inherited_protection.as_ref(),
            secret.replacement.as_ref(),
        ) {
            verify_copy_source(source_vault.backend(vault), protection, value)?;
        }
        let metadata = vault
            .get_metadata(&secret.name)
            .map_err(|error| preflight_vault(&secret.name, error))?;
        let validation = vault
            .get_validation_metadata_exact(&secret.name)
            .map_err(|error| preflight_vault(&secret.name, error))?;
        secret_snapshots.push(SecretSnapshot {
            name: secret.name,
            before,
            metadata,
            validation,
            after: secret.replacement,
            inherited_protection: secret.inherited_protection,
            touched: false,
        });
    }

    let mut created_directories = BTreeMap::new();
    let mut unresolved_directory_effect = false;
    let mut namespace_durability_verified = true;
    let mut changed_source = None;
    let commit_result = (|| {
        for snapshot in file_snapshots
            .iter_mut()
            .filter(|snapshot| !snapshot.commit_last)
        {
            commit_file(
                snapshot,
                transaction_lock,
                &mut created_directories,
                &mut unresolved_directory_effect,
                &mut namespace_durability_verified,
                writer,
            )?;
        }

        for snapshot in &mut secret_snapshots {
            let expected = snapshot.before.as_ref().map(|value| value.as_str());
            let replacement = snapshot.after.as_ref().map(|value| value.as_str());
            match vault.compare_and_swap(&snapshot.name, expected, replacement) {
                Ok(true) => snapshot.touched = true,
                Ok(false) => {
                    return Err((
                        snapshot.name.clone(),
                        InitTransactionError::ConcurrentChange {
                            target: snapshot.name.clone(),
                        }
                        .to_string(),
                    ));
                }
                Err(_error) => {
                    let current_is_after = ensure_secret_state(vault, snapshot, true).is_ok();
                    let current_is_before = ensure_secret_state(vault, snapshot, false).is_ok();
                    // A backend may report failure after mutating, or another
                    // writer may race the operation. Mark ambiguous state as
                    // touched so rollback fails closed instead of claiming a
                    // complete restoration.
                    snapshot.touched = current_is_after || !current_is_before;
                    return Err((
                        snapshot.name.clone(),
                        "atomic vault compare-and-swap failed".to_string(),
                    ));
                }
            }
            ensure_secret_state(vault, snapshot, true)
                .map_err(|error| (snapshot.name.clone(), error.to_string()))?;
            if let Some(protection) = snapshot.inherited_protection.as_ref() {
                apply_inherited_protection(vault, source_vault, &snapshot.name, protection)
                    .map_err(|error| commit_failure(&snapshot.name, error, &mut changed_source))?;
            }
            ensure_secret_metadata(vault, snapshot, true)
                .map_err(|error| (snapshot.name.clone(), error.to_string()))?;
        }

        // Every copy source must still be exactly what its destination
        // inherited after all vault writes, before the final file makes the
        // copy usable; otherwise the copies roll back.
        for snapshot in &secret_snapshots {
            if let (Some(protection), Some(value)) = (
                snapshot.inherited_protection.as_ref(),
                snapshot.after.as_ref(),
            ) {
                verify_copy_source(source_vault.backend(vault), protection, value)
                    .map_err(|error| commit_failure(&snapshot.name, error, &mut changed_source))?;
            }
        }

        for snapshot in file_snapshots
            .iter_mut()
            .filter(|snapshot| snapshot.commit_last)
        {
            commit_file(
                snapshot,
                transaction_lock,
                &mut created_directories,
                &mut unresolved_directory_effect,
                &mut namespace_durability_verified,
                writer,
            )?;
        }
        Ok::<(), (String, String)>(())
    })();

    if let Err((target, reason)) = commit_result {
        let files_ok = rollback_files(&mut file_snapshots);
        release_file_capabilities(&mut file_snapshots);
        let directories_ok = rollback_directories(created_directories, unresolved_directory_effect);
        let vault_ok = rollback_secrets(vault, &mut secret_snapshots);
        return if files_ok && directories_ok && vault_ok {
            Err(match changed_source {
                Some(source_name) => InitTransactionError::SourceChangedDuringCommit {
                    target,
                    source_name,
                },
                None => InitTransactionError::Commit { target, reason },
            })
        } else {
            Err(InitTransactionError::RollbackIncomplete { target })
        };
    }

    let receipt = InitReceipt {
        secret_names: secret_snapshots.iter().map(|s| s.name.clone()).collect(),
        file_paths: file_snapshots.iter().map(|f| f.path.clone()).collect(),
        namespace_durability_verified,
    };
    if !receipt.namespace_durability_verified {
        phantom_core::interactive_warn::emit(NAMESPACE_DURABILITY_WARNING);
    }
    Ok(receipt)
}

/// A commit-stage failure as `(target, reason)`, remembering the copy source
/// whose change caused it so the restored outcome can name it structurally.
fn commit_failure(
    target: &str,
    error: InitTransactionError,
    changed_source: &mut Option<String>,
) -> (String, String) {
    if let InitTransactionError::SourceChanged { source_name } = &error {
        *changed_source = Some(source_name.clone());
    }
    (target.to_string(), error.to_string())
}

fn commit_file(
    snapshot: &mut FileSnapshot,
    transaction_lock: &ProjectTransactionLock,
    created_directories: &mut BTreeMap<PathBuf, AnchoredCreatedDirectory>,
    unresolved_directory_effect: &mut bool,
    namespace_durability_verified: &mut bool,
    writer: &dyn FileWriter,
) -> Result<(), (String, String)> {
    create_missing_parents(
        snapshot,
        transaction_lock,
        created_directories,
        unresolved_directory_effect,
        namespace_durability_verified,
    )
    .map_err(|error| (snapshot.path.display().to_string(), error.to_string()))?;
    ensure_file_state(snapshot, false)
        .map_err(|error| (snapshot.path.display().to_string(), error.to_string()))?;
    let permissions = if snapshot.executable {
        AnchoredFilePermissions::executable()
    } else {
        snapshot
            .before
            .as_ref()
            .map(AnchoredRead::permissions)
            .unwrap_or_else(AnchoredFilePermissions::private)
    };
    let target = snapshot
        .target
        .as_ref()
        .expect("missing parents are resolved before file commit");
    match writer.write(
        target,
        snapshot.before.as_ref(),
        snapshot.after.as_slice(),
        permissions,
    ) {
        Ok(AnchoredEffect::Durable(committed)) => {
            snapshot.touched = true;
            snapshot.committed = Some(committed);
        }
        Ok(AnchoredEffect::CommittedVerifiedButDurabilityUncertain { value }) => {
            snapshot.touched = true;
            snapshot.committed = Some(value);
            *namespace_durability_verified = false;
        }
        Ok(AnchoredEffect::CommittedButUncertain { value, error }) => {
            snapshot.touched = true;
            snapshot.committed = Some(value);
            return Err((snapshot.path.display().to_string(), error.to_string()));
        }
        Err(error) => {
            classify_failed_file_write(snapshot);
            return Err((snapshot.path.display().to_string(), error.to_string()));
        }
    }
    ensure_file_state(snapshot, true)
        .map_err(|error| (snapshot.path.display().to_string(), error.to_string()))
}

fn preflight_vault(name: &str, _error: PhantomError) -> InitTransactionError {
    InitTransactionError::Preflight {
        target: name.to_string(),
        reason: "vault snapshot failed".to_string(),
    }
}

fn snapshot_file(
    transaction_lock: &ProjectTransactionLock,
    mut file: InitFile,
) -> Result<FileSnapshot, InitTransactionError> {
    let relative = transaction_lock
        .relative_project_path(&file.path)
        .map_err(|error| InitTransactionError::Preflight {
            target: file.path.display().to_string(),
            reason: error.to_string(),
        })?;
    let components = relative
        .components()
        .map(|component| match component {
            std::path::Component::Normal(value) => Ok(value.to_os_string()),
            _ => Err(InitTransactionError::Preflight {
                target: file.path.display().to_string(),
                reason: "project file target must contain only normal relative components"
                    .to_string(),
            }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (leaf, parents) =
        components
            .split_last()
            .ok_or_else(|| InitTransactionError::Preflight {
                target: file.path.display().to_string(),
                reason: "project file target cannot name the project root".to_string(),
            })?;

    let mut parent_anchor = None;
    let mut existing_parent_path = PathBuf::new();
    let mut missing_parent_paths = Vec::new();
    for (index, component) in parents.iter().enumerate() {
        let anchor = parent_anchor
            .as_ref()
            .unwrap_or_else(|| transaction_lock.project_anchor());
        match anchor.open_subdirectory(Path::new(component.as_os_str())) {
            Ok(next) => {
                existing_parent_path.push(component);
                parent_anchor = Some(next);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut missing_path = existing_parent_path.clone();
                for missing in &parents[index..] {
                    missing_path.push(missing);
                    missing_parent_paths.push(missing_path.clone());
                }
                break;
            }
            Err(error) => {
                return Err(InitTransactionError::Preflight {
                    target: file.path.display().to_string(),
                    reason: error.to_string(),
                });
            }
        }
    }

    let target = if missing_parent_paths.is_empty() {
        let anchor = parent_anchor
            .as_ref()
            .unwrap_or_else(|| transaction_lock.project_anchor());
        Some(
            anchor
                .target(Path::new(leaf.as_os_str()))
                .map_err(|error| InitTransactionError::Preflight {
                    target: file.path.display().to_string(),
                    reason: error.to_string(),
                })?,
        )
    } else {
        None
    };
    let before = match target.as_ref() {
        Some(target) => target
            .read_regular()
            .map_err(|error| InitTransactionError::Preflight {
                target: file.path.display().to_string(),
                reason: error.to_string(),
            })?,
        None => None,
    };
    if let Some(expected_before) = file.expected_before.as_ref() {
        let matches = before.as_ref().map(AnchoredRead::bytes)
            == expected_before.as_ref().map(|value| value.as_slice());
        if !matches {
            return Err(InitTransactionError::ConcurrentChange {
                target: file.path.display().to_string(),
            });
        }
    }
    if file
        .expected_identity
        .is_some_and(|expected| before.as_ref().map(AnchoredRead::identity) != Some(expected))
        || file.expected_permissions.as_ref().is_some_and(|expected| {
            before.as_ref().map(AnchoredRead::permissions).as_ref() != Some(expected)
        })
    {
        return Err(InitTransactionError::ConcurrentChange {
            target: file.path.display().to_string(),
        });
    }

    Ok(FileSnapshot {
        path: file.path,
        target,
        parent_anchor,
        existing_parent_path,
        missing_parent_paths,
        leaf: leaf.clone(),
        before,
        after: std::mem::take(&mut file.content),
        executable: file.executable,
        commit_last: file.commit_last,
        touched: false,
        committed: None,
    })
}

fn create_missing_parents(
    snapshot: &mut FileSnapshot,
    transaction_lock: &ProjectTransactionLock,
    created_directories: &mut BTreeMap<PathBuf, AnchoredCreatedDirectory>,
    unresolved_directory_effect: &mut bool,
    namespace_durability_verified: &mut bool,
) -> std::io::Result<()> {
    for path in &snapshot.missing_parent_paths {
        if created_directories.contains_key(path) {
            continue;
        }
        let parent_path = path.parent().unwrap_or_else(|| Path::new(""));
        let leaf = path
            .file_name()
            .ok_or_else(|| std::io::Error::other("planned parent has no directory name"))?;
        let creation = {
            let anchor = if parent_path.as_os_str().is_empty() {
                transaction_lock.project_anchor()
            } else if let Some(created) = created_directories.get(parent_path) {
                created.anchor()
            } else if parent_path == snapshot.existing_parent_path {
                snapshot
                    .parent_anchor
                    .as_ref()
                    .unwrap_or_else(|| transaction_lock.project_anchor())
            } else {
                return Err(std::io::Error::other(
                    "planned parent capability is unavailable",
                ));
            };
            anchor.create_private_child(Path::new(leaf))?
        };
        record_directory_creation(
            path,
            creation,
            created_directories,
            unresolved_directory_effect,
            namespace_durability_verified,
        )?;
    }
    if snapshot.target.is_none() {
        let anchor = snapshot
            .missing_parent_paths
            .last()
            .and_then(|path| created_directories.get(path))
            .map(AnchoredCreatedDirectory::anchor)
            .or(snapshot.parent_anchor.as_ref())
            .unwrap_or_else(|| transaction_lock.project_anchor());
        snapshot.target = Some(anchor.target(Path::new(snapshot.leaf.as_os_str()))?);
    }
    Ok(())
}

fn record_directory_creation(
    path: &Path,
    creation: AnchoredDirectoryCreation,
    created_directories: &mut BTreeMap<PathBuf, AnchoredCreatedDirectory>,
    unresolved_directory_effect: &mut bool,
    namespace_durability_verified: &mut bool,
) -> std::io::Result<()> {
    match creation {
        AnchoredDirectoryCreation::Durable(created) => {
            created_directories.insert(path.to_path_buf(), created);
            Ok(())
        }
        AnchoredDirectoryCreation::CommittedVerifiedButDurabilityUncertain { receipt } => {
            created_directories.insert(path.to_path_buf(), receipt);
            *namespace_durability_verified = false;
            Ok(())
        }
        AnchoredDirectoryCreation::CommittedButUncertain { receipt, error } => {
            if let Some(created) = receipt {
                created_directories.insert(path.to_path_buf(), created);
            } else {
                *unresolved_directory_effect = true;
            }
            Err(error)
        }
    }
}

fn classify_failed_file_write(snapshot: &mut FileSnapshot) {
    let Some(target) = snapshot.target.as_ref() else {
        return;
    };
    match target.read_regular() {
        Ok(current) if current.as_ref() == snapshot.before.as_ref() => {}
        _ => snapshot.touched = true,
    }
}

fn ensure_secret_state(
    vault: &dyn VaultBackend,
    snapshot: &SecretSnapshot,
    after: bool,
) -> Result<(), InitTransactionError> {
    let expected = if after {
        snapshot.after.as_ref().map(|value| value.as_str())
    } else {
        snapshot.before.as_ref().map(|value| value.as_str())
    };
    let current = match vault.retrieve(&snapshot.name) {
        Ok(value) => Some(value),
        Err(PhantomError::SecretNotFound(_)) => None,
        Err(_error) => {
            return Err(InitTransactionError::Preflight {
                target: snapshot.name.clone(),
                reason: "vault state verification failed".to_string(),
            });
        }
    };
    if current.as_ref().map(|value| value.as_str()) == expected {
        Ok(())
    } else {
        Err(InitTransactionError::ConcurrentChange {
            target: snapshot.name.clone(),
        })
    }
}

/// Require a copy source to still hold the copied value and exactly the
/// metadata its destination inherits. A missing source, a new value (a
/// rotation), or any metadata change (a demotion, a new expiry or policy, a
/// rotation stamp) is [`InitTransactionError::SourceChanged`].
fn verify_copy_source(
    sources: &dyn VaultBackend,
    protection: &InheritedProtection,
    copied_value: &str,
) -> Result<(), InitTransactionError> {
    let source_changed = || InitTransactionError::SourceChanged {
        source_name: protection.source_name.clone(),
    };
    let read_failed = || InitTransactionError::Preflight {
        target: protection.source_name.clone(),
        reason: "copy source verification failed".to_string(),
    };
    let value = match sources.retrieve(&protection.source_name) {
        Ok(value) => value,
        Err(PhantomError::SecretNotFound(_)) => return Err(source_changed()),
        Err(_) => return Err(read_failed()),
    };
    if value.as_str() != copied_value {
        return Err(source_changed());
    }
    let metadata = sources
        .get_metadata(&protection.source_name)
        .map_err(|_| read_failed())?;
    if metadata != protection.source_metadata {
        return Err(source_changed());
    }
    Ok(())
}

/// Replace the backend's fresh metadata on a just-created entry with the
/// source's lifecycle metadata. Rolling the entry back deletes this metadata
/// with it.
///
/// In one vault the write is a single metadata compare-and-swap batch that
/// also requires the source's metadata to be unchanged, so a demotion, expiry
/// or rotation stamp can never land between the check and the inherited
/// write. A source in another vault is checked right after the write.
fn apply_inherited_protection(
    vault: &dyn VaultBackend,
    source_vault: SourceVault<'_>,
    name: &str,
    protection: &InheritedProtection,
) -> Result<(), InitTransactionError> {
    let source_changed = || InitTransactionError::SourceChanged {
        source_name: protection.source_name.clone(),
    };
    let current = vault
        .get_metadata(name)
        .map_err(|_| InitTransactionError::Preflight {
            target: name.to_string(),
            reason: "vault metadata read failed".to_string(),
        })?;
    let destination = MetadataCas {
        name: name.to_string(),
        expected: current,
        replacement: Some(protection.inherited.clone()),
    };
    let result = match source_vault {
        SourceVault::Destination => vault.compare_and_swap_metadata_batch(&[
            destination,
            MetadataCas {
                name: protection.source_name.clone(),
                expected: protection.source_metadata.clone(),
                replacement: protection.source_metadata.clone(),
            },
        ]),
        SourceVault::Separate(_) => vault.compare_and_swap_metadata_batch(&[destination]),
    };
    match result {
        Ok(true) => {}
        // The batch cannot tell which before-image moved: name the source
        // when it is the one that drifted, the destination otherwise.
        Ok(false) => {
            return Err(
                match source_metadata_unchanged(source_vault.backend(vault), protection) {
                    Ok(true) => InitTransactionError::ConcurrentChange {
                        target: name.to_string(),
                    },
                    _ => source_changed(),
                },
            );
        }
        Err(PhantomError::SecretNotFound(missing)) if missing == protection.source_name => {
            return Err(source_changed());
        }
        Err(_) => {
            return Err(InitTransactionError::Preflight {
                target: name.to_string(),
                reason: "inherited source metadata could not be written".to_string(),
            });
        }
    }
    if matches!(source_vault, SourceVault::Separate(_))
        && !source_metadata_unchanged(source_vault.backend(vault), protection)?
    {
        return Err(source_changed());
    }
    Ok(())
}

fn source_metadata_unchanged(
    sources: &dyn VaultBackend,
    protection: &InheritedProtection,
) -> Result<bool, InitTransactionError> {
    sources
        .get_metadata(&protection.source_name)
        .map(|metadata| metadata == protection.source_metadata)
        .map_err(|_| InitTransactionError::Preflight {
            target: protection.source_name.clone(),
            reason: "copy source verification failed".to_string(),
        })
}

/// Verify lifecycle and validation metadata for the committed (`after`) or
/// restored (`!after`) state of an entry that existed before the transaction.
fn ensure_secret_metadata(
    vault: &dyn VaultBackend,
    snapshot: &SecretSnapshot,
    after: bool,
) -> Result<(), InitTransactionError> {
    if after && snapshot.after.is_none() {
        let metadata_absent = vault
            .get_metadata(&snapshot.name)
            .map_err(|_| InitTransactionError::Preflight {
                target: snapshot.name.clone(),
                reason: "vault metadata verification failed".to_string(),
            })?
            .is_none();
        let validation_absent = vault
            .get_validation_metadata_exact(&snapshot.name)
            .map_err(|_| InitTransactionError::Preflight {
                target: snapshot.name.clone(),
                reason: "vault validation metadata verification failed".to_string(),
            })?
            .is_none();
        return if metadata_absent && validation_absent {
            Ok(())
        } else {
            Err(InitTransactionError::ConcurrentChange {
                target: snapshot.name.clone(),
            })
        };
    }
    // New entries intentionally receive backend-generated creation metadata.
    // Deleting the entry during rollback also deletes that metadata.
    if snapshot.before.is_none() {
        return Ok(());
    }
    // A committed replacement with a different value drops the old
    // validation verdict; a restored entry carries its exact before-image.
    let expected_validation = if after && value_changed(snapshot) {
        None
    } else {
        snapshot.validation.clone()
    };
    let metadata_matches =
        vault
            .get_metadata(&snapshot.name)
            .map_err(|_| InitTransactionError::Preflight {
                target: snapshot.name.clone(),
                reason: "vault metadata verification failed".to_string(),
            })?
            == snapshot.metadata;
    let validation_matches = vault
        .get_validation_metadata_exact(&snapshot.name)
        .map_err(|_| InitTransactionError::Preflight {
            target: snapshot.name.clone(),
            reason: "vault validation metadata verification failed".to_string(),
        })?
        == expected_validation;
    if metadata_matches && validation_matches {
        Ok(())
    } else {
        Err(InitTransactionError::ConcurrentChange {
            target: snapshot.name.clone(),
        })
    }
}

fn ensure_file_state(snapshot: &FileSnapshot, after: bool) -> Result<(), InitTransactionError> {
    let expected = if after {
        snapshot.committed.as_ref()
    } else {
        snapshot.before.as_ref()
    };
    let current = snapshot
        .target
        .as_ref()
        .expect("file target is retained before state verification")
        .read_regular();
    if matches!(current, Ok(current) if current.as_ref() == expected) {
        Ok(())
    } else {
        Err(InitTransactionError::ConcurrentChange {
            target: snapshot.path.display().to_string(),
        })
    }
}

fn rollback_files(snapshots: &mut [FileSnapshot]) -> bool {
    let mut ok = true;
    for snapshot in snapshots
        .iter_mut()
        .rev()
        .filter(|snapshot| snapshot.touched)
    {
        let Some(committed) = snapshot.committed.take() else {
            ok = false;
            continue;
        };
        let Some(target) = snapshot.target.as_ref() else {
            ok = false;
            continue;
        };
        let restored = match &snapshot.before {
            Some(before) => match target.replace_if_exact_with_permissions(
                Some(&committed),
                before.bytes(),
                before.permissions(),
            ) {
                Ok(AnchoredEffect::Durable(_)) => true,
                Ok(AnchoredEffect::CommittedVerifiedButDurabilityUncertain { .. }) => {
                    eprintln!(
                        "warning: transaction file rollback committed and was verified, but directory crash durability is not provable on this platform"
                    );
                    true
                }
                Ok(AnchoredEffect::CommittedButUncertain { .. }) | Err(_) => false,
            },
            None => match target.unlink_if_exact(&committed) {
                Ok(AnchoredEffect::Durable(())) => true,
                Ok(AnchoredEffect::CommittedVerifiedButDurabilityUncertain { value: () }) => {
                    eprintln!(
                        "warning: transaction file rollback committed and was verified, but directory crash durability is not provable on this platform"
                    );
                    true
                }
                Ok(AnchoredEffect::CommittedButUncertain { .. }) | Err(_) => false,
            },
        };
        if !restored {
            ok = false;
        } else {
            snapshot.touched = false;
        }
    }
    ok
}

fn release_file_capabilities(snapshots: &mut [FileSnapshot]) {
    for snapshot in snapshots {
        // On Windows every retained descendant handle intentionally omits
        // FILE_SHARE_DELETE. Close all file-target and pre-existing-parent
        // handles before consuming exact created-directory removal receipts.
        snapshot.target.take();
        snapshot.parent_anchor.take();
    }
}

fn rollback_directories(
    created: BTreeMap<PathBuf, AnchoredCreatedDirectory>,
    unresolved_directory_effect: bool,
) -> bool {
    let mut directories = created.into_iter().collect::<Vec<_>>();
    directories.sort_by_key(|(path, _)| path.components().count());
    let mut ok = !unresolved_directory_effect;
    while let Some((_, directory)) = directories.pop() {
        match directory.remove_if_empty_exact() {
            Ok(AnchoredEffect::Durable(())) => {}
            Ok(AnchoredEffect::CommittedVerifiedButDurabilityUncertain { value: () }) => {
                eprintln!(
                    "warning: transaction directory rollback committed and was verified, but directory crash durability is not provable on this platform"
                );
            }
            Ok(AnchoredEffect::CommittedButUncertain { .. }) | Err(_) => ok = false,
        }
    }
    ok
}

fn rollback_secrets(vault: &dyn VaultBackend, snapshots: &mut [SecretSnapshot]) -> bool {
    let mut ok = true;
    for snapshot in snapshots
        .iter_mut()
        .rev()
        .filter(|snapshot| snapshot.touched)
    {
        let replacement = snapshot.before.as_ref().map(|before| before.as_str());
        let expected_after = snapshot.after.as_ref().map(|after| after.as_str());
        let result = vault.compare_and_swap(&snapshot.name, expected_after, replacement);
        let metadata_restored = match result {
            Ok(true) if snapshot.after.is_none() => restore_deleted_metadata(vault, snapshot),
            Ok(true) if snapshot.before.is_some() && value_changed(snapshot) => {
                restore_validation(vault, snapshot)
            }
            Ok(true) => true,
            _ => false,
        };
        if !metadata_restored
            || (snapshot.before.is_some()
                && ensure_secret_metadata(vault, snapshot, false).is_err())
        {
            ok = false;
        } else {
            snapshot.touched = false;
        }
    }
    ok
}

fn restore_deleted_metadata(vault: &dyn VaultBackend, snapshot: &SecretSnapshot) -> bool {
    let current_metadata = match vault.get_metadata(&snapshot.name) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if !matches!(
        vault.compare_and_swap_metadata(
            &snapshot.name,
            current_metadata.as_ref(),
            snapshot.metadata.clone()
        ),
        Ok(true)
    ) {
        return false;
    }
    restore_validation(vault, snapshot)
}

fn value_changed(snapshot: &SecretSnapshot) -> bool {
    snapshot.before.as_ref().map(|value| value.as_str())
        != snapshot.after.as_ref().map(|value| value.as_str())
}

/// Put back the exact validation before-image after the backend dropped it
/// because the value under the name changed.
fn restore_validation(vault: &dyn VaultBackend, snapshot: &SecretSnapshot) -> bool {
    let current_validation = match vault.get_validation_metadata_exact(&snapshot.name) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if current_validation == snapshot.validation {
        return true;
    }
    matches!(
        vault.compare_and_swap_validation_metadata(
            &snapshot.name,
            current_validation.as_ref(),
            snapshot.validation.clone()
        ),
        Ok(true)
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn init_errors_name_the_fix() {
        let cases = [
            (
                InitTransactionError::Preflight {
                    target: "T".into(),
                    reason: "R".into(),
                },
                "Nothing was changed",
            ),
            (
                InitTransactionError::ConcurrentChange { target: "T".into() },
                "re-run the command",
            ),
            (
                InitTransactionError::Commit {
                    target: "T".into(),
                    reason: "R".into(),
                },
                "re-run the command",
            ),
            (
                InitTransactionError::RollbackIncomplete { target: "T".into() },
                "`phantom doctor`",
            ),
        ];
        for (error, needle) in cases {
            let text = error.to_string();
            assert!(text.contains(needle), "{text}");
        }
    }

    use super::*;
    use crate::file::FileVault;
    use phantom_core::error::Result as PhantomResult;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    #[test]
    fn stale_reviewed_file_is_rejected_before_vault_decryption() {
        let dir = TempDir::new().unwrap();
        let inner = vault(&dir);
        inner.store("ENTRY", "synthetic-test-value").unwrap();
        let locked = FileVault::new(
            &dir.path().canonicalize().unwrap(),
            "init-test",
            "different-test-passphrase".into(),
        )
        .unwrap();
        assert!(locked.exists("ENTRY").is_err());
        let path = dir.path().join("state");
        std::fs::write(&path, b"concurrent owner").unwrap();
        let error = commit_init(
            dir.path(),
            &locked,
            vec![InitSecret::replace_if_unchanged(
                "NEW",
                None::<String>,
                "synthetic-test-value",
            )],
            vec![InitFile::replace_if_unchanged(
                &path,
                Some(b"reviewed".to_vec()),
                b"replacement".to_vec(),
            )],
        )
        .unwrap_err();
        assert!(matches!(
            error,
            InitTransactionError::ConcurrentChange { .. }
        ));
        assert!(!inner.exists("NEW").unwrap());
        assert_eq!(std::fs::read(path).unwrap(), b"concurrent owner");
    }

    /// `phantom init` commits every secret through one vault handle, so the
    /// whole transaction costs one Argon2id derivation however many secrets
    /// the dotenv holds. Run with `--nocapture` for the timing.
    #[test]
    fn init_commit_derives_one_vault_key_for_all_secrets() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let secrets = (0..10)
            .map(|index| {
                InitSecret::replace_if_unchanged(
                    format!("SECRET_{index}"),
                    None::<String>,
                    "synthetic-test-value",
                )
            })
            .collect();
        let before = crate::crypto::derivations();
        let started = std::time::Instant::now();
        commit_init(dir.path(), &vault, secrets, Vec::new()).unwrap();
        let elapsed = started.elapsed();
        let derived = crate::crypto::derivations() - before;
        eprintln!("init commit of 10 secrets: {elapsed:?}, {derived} derivation(s)");
        assert_eq!(derived, 1);
        assert_eq!(vault.list().unwrap().len(), 10);
    }

    #[test]
    fn concurrent_exact_init_writers_commit_one_complete_winner() {
        let dir = TempDir::new().unwrap();
        let vault = std::sync::Arc::new(vault(&dir));
        let path = dir.path().join("state");
        std::fs::write(&path, b"reviewed").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(24));
        let mut workers = Vec::new();
        for index in 0..24 {
            let vault = std::sync::Arc::clone(&vault);
            let barrier = std::sync::Arc::clone(&barrier);
            let root = dir.path().to_path_buf();
            let path = path.clone();
            workers.push(std::thread::spawn(move || {
                let output = format!("writer-{index}").into_bytes();
                barrier.wait();
                let result = commit_init(
                    &root,
                    vault.as_ref(),
                    vec![InitSecret::replace_if_unchanged(
                        "CONTENDED",
                        None::<String>,
                        "synthetic-test-value",
                    )],
                    vec![
                        InitFile::replace_if_unchanged(
                            &path,
                            Some(b"reviewed".to_vec()),
                            output.clone(),
                        ),
                        InitFile::replace(root.join("receipt"), output.clone()).commit_last(),
                    ],
                );
                (result, output)
            }));
        }
        // Reap every worker before reporting a failure so no transaction can
        // outlive the temporary project that owns its payloads.
        let results: Vec<_> = workers.into_iter().map(|worker| worker.join()).collect();
        let mut winners = Vec::new();
        let mut conflicts = 0;
        for result in results {
            let (result, output) = result.unwrap();
            match result {
                Ok(_) => winners.push(output),
                Err(InitTransactionError::ConcurrentChange { .. }) => conflicts += 1,
                Err(error) => panic!("unexpected init failure: {error}"),
            }
        }
        assert_eq!(winners.len(), 1);
        assert_eq!(conflicts, 23);
        assert!(vault.exists("CONTENDED").unwrap());
        assert_eq!(std::fs::read(path).unwrap(), winners[0]);
        assert_eq!(
            std::fs::read(dir.path().join("receipt")).unwrap(),
            winners[0]
        );
    }

    struct FailingVault {
        inner: FileVault,
        stores: AtomicUsize,
        fail_store: usize,
    }

    impl VaultBackend for FailingVault {
        fn store(&self, name: &str, value: &str) -> PhantomResult<()> {
            let call = self.stores.fetch_add(1, Ordering::SeqCst) + 1;
            if call == self.fail_store {
                return Err(PhantomError::VaultError("injected store failure".into()));
            }
            self.inner.store(name, value)
        }
        fn retrieve(&self, name: &str) -> PhantomResult<Zeroizing<String>> {
            self.inner.retrieve(name)
        }
        fn delete(&self, name: &str) -> PhantomResult<()> {
            self.inner.delete(name)
        }
        fn compare_and_swap(
            &self,
            name: &str,
            expected: Option<&str>,
            replacement: Option<&str>,
        ) -> PhantomResult<bool> {
            let call = self.stores.fetch_add(1, Ordering::SeqCst) + 1;
            if call == self.fail_store {
                return Err(PhantomError::VaultError("injected CAS failure".into()));
            }
            self.inner.compare_and_swap(name, expected, replacement)
        }
        fn list(&self) -> PhantomResult<Vec<String>> {
            self.inner.list()
        }
        fn backend_name(&self) -> &str {
            "failing"
        }
        fn get_metadata(&self, name: &str) -> PhantomResult<Option<SecretMetadata>> {
            self.inner.get_metadata(name)
        }
        fn set_metadata(&self, name: &str, meta: SecretMetadata) -> PhantomResult<()> {
            self.inner.set_metadata(name, meta)
        }
        fn get_validation_metadata(&self, name: &str) -> PhantomResult<ValidationMetadata> {
            self.inner.get_validation_metadata(name)
        }
        fn set_validation_metadata(
            &self,
            name: &str,
            meta: ValidationMetadata,
        ) -> PhantomResult<()> {
            self.inner.set_validation_metadata(name, meta)
        }
    }

    struct FailingWriter {
        calls: AtomicUsize,
        fail: usize,
    }
    impl FileWriter for FailingWriter {
        fn write(
            &self,
            target: &AnchoredTarget,
            expected: Option<&AnchoredRead>,
            content: &[u8],
            permissions: AnchoredFilePermissions,
        ) -> std::io::Result<AnchoredEffect<AnchoredRead>> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == self.fail {
                Err(std::io::Error::other("injected write failure"))
            } else {
                target.replace_if_exact_with_permissions(expected, content, permissions)
            }
        }
    }

    struct WriteThenFail;
    impl FileWriter for WriteThenFail {
        fn write(
            &self,
            target: &AnchoredTarget,
            expected: Option<&AnchoredRead>,
            content: &[u8],
            permissions: AnchoredFilePermissions,
        ) -> std::io::Result<AnchoredEffect<AnchoredRead>> {
            let value =
                match target.replace_if_exact_with_permissions(expected, content, permissions)? {
                    AnchoredEffect::Durable(value)
                    | AnchoredEffect::CommittedVerifiedButDurabilityUncertain { value }
                    | AnchoredEffect::CommittedButUncertain { value, .. } => value,
                };
            Ok(AnchoredEffect::CommittedButUncertain {
                value,
                error: std::io::Error::other("ambiguous write result"),
            })
        }
    }

    struct VerifiedButDurabilityUncertainWriter;
    impl FileWriter for VerifiedButDurabilityUncertainWriter {
        fn write(
            &self,
            target: &AnchoredTarget,
            expected: Option<&AnchoredRead>,
            content: &[u8],
            permissions: AnchoredFilePermissions,
        ) -> std::io::Result<AnchoredEffect<AnchoredRead>> {
            let value =
                match target.replace_if_exact_with_permissions(expected, content, permissions)? {
                    AnchoredEffect::Durable(value)
                    | AnchoredEffect::CommittedVerifiedButDurabilityUncertain { value }
                    | AnchoredEffect::CommittedButUncertain { value, .. } => value,
                };
            Ok(AnchoredEffect::CommittedVerifiedButDurabilityUncertain { value })
        }
    }

    struct ConcurrentWriter;
    impl FileWriter for ConcurrentWriter {
        fn write(
            &self,
            target: &AnchoredTarget,
            expected: Option<&AnchoredRead>,
            _content: &[u8],
            permissions: AnchoredFilePermissions,
        ) -> std::io::Result<AnchoredEffect<AnchoredRead>> {
            let _ = target.replace_if_exact_with_permissions(
                expected,
                b"CONCURRENT=owner\n",
                permissions,
            )?;
            Err(std::io::Error::other("connection lost after write"))
        }
    }

    #[cfg(unix)]
    struct SwapRootBeforeWrite {
        original: PathBuf,
        moved: PathBuf,
    }

    #[cfg(unix)]
    impl FileWriter for SwapRootBeforeWrite {
        fn write(
            &self,
            target: &AnchoredTarget,
            expected: Option<&AnchoredRead>,
            content: &[u8],
            permissions: AnchoredFilePermissions,
        ) -> std::io::Result<AnchoredEffect<AnchoredRead>> {
            std::fs::rename(&self.original, &self.moved)?;
            std::fs::create_dir(&self.original)?;
            std::fs::write(self.original.join("state"), b"decoy")?;
            target.replace_if_exact_with_permissions(expected, content, permissions)
        }
    }

    #[cfg(unix)]
    struct SwapAfterFirstThenFailSecond {
        calls: AtomicUsize,
        original: PathBuf,
        moved: PathBuf,
    }

    #[cfg(unix)]
    impl FileWriter for SwapAfterFirstThenFailSecond {
        fn write(
            &self,
            target: &AnchoredTarget,
            expected: Option<&AnchoredRead>,
            content: &[u8],
            permissions: AnchoredFilePermissions,
        ) -> std::io::Result<AnchoredEffect<AnchoredRead>> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == 1 {
                let effect =
                    target.replace_if_exact_with_permissions(expected, content, permissions)?;
                std::fs::rename(&self.original, &self.moved)?;
                std::fs::create_dir(&self.original)?;
                std::fs::write(self.original.join("first"), b"decoy-first")?;
                std::fs::write(self.original.join("second"), b"decoy-second")?;
                Ok(effect)
            } else {
                Err(std::io::Error::other("injected second write failure"))
            }
        }
    }

    fn vault(dir: &TempDir) -> FileVault {
        FileVault::new(
            &dir.path().canonicalize().unwrap(),
            "init-test",
            "passphrase".to_string(),
        )
        .unwrap()
    }

    /// Store a copy source with exact metadata (`None` removes the backend's
    /// creation stamp).
    fn seed_source(vault: &FileVault, name: &str, value: &str, metadata: Option<&SecretMetadata>) {
        vault.store(name, value).unwrap();
        let current = vault.get_metadata(name).unwrap();
        assert!(vault
            .compare_and_swap_metadata(name, current.as_ref(), metadata.cloned())
            .unwrap());
    }

    /// A concurrent writer's effect, run once at a staged point of a copy.
    type Interleave = Box<dyn FnOnce(&FileVault) + Send>;

    /// A file vault that runs a staged effect right after the CAS that
    /// creates a named entry, i.e. mid-commit, after the transaction's
    /// preflight already verified the copy source.
    struct InterleavingVault {
        inner: FileVault,
        after_create: std::sync::Mutex<Option<(String, Interleave)>>,
    }

    impl InterleavingVault {
        fn new(inner: FileVault, name: &str, effect: Interleave) -> Self {
            Self {
                inner,
                after_create: std::sync::Mutex::new(Some((name.to_string(), effect))),
            }
        }
    }

    impl VaultBackend for InterleavingVault {
        fn store(&self, name: &str, value: &str) -> PhantomResult<()> {
            self.inner.store(name, value)
        }
        fn retrieve(&self, name: &str) -> PhantomResult<Zeroizing<String>> {
            self.inner.retrieve(name)
        }
        fn delete(&self, name: &str) -> PhantomResult<()> {
            self.inner.delete(name)
        }
        fn compare_and_swap(
            &self,
            name: &str,
            expected: Option<&str>,
            replacement: Option<&str>,
        ) -> PhantomResult<bool> {
            let swapped = self.inner.compare_and_swap(name, expected, replacement)?;
            if swapped && expected.is_none() {
                let mut slot = self.after_create.lock().unwrap();
                if slot.as_ref().is_some_and(|(staged, _)| staged == name) {
                    let (_, effect) = slot.take().unwrap();
                    effect(&self.inner);
                }
            }
            Ok(swapped)
        }
        fn list(&self) -> PhantomResult<Vec<String>> {
            self.inner.list()
        }
        fn backend_name(&self) -> &str {
            "interleaving"
        }
        fn get_metadata(&self, name: &str) -> PhantomResult<Option<SecretMetadata>> {
            self.inner.get_metadata(name)
        }
        fn compare_and_swap_metadata_batch(&self, changes: &[MetadataCas]) -> PhantomResult<bool> {
            self.inner.compare_and_swap_metadata_batch(changes)
        }
        fn get_validation_metadata_exact(
            &self,
            name: &str,
        ) -> PhantomResult<Option<ValidationMetadata>> {
            self.inner.get_validation_metadata_exact(name)
        }
        fn compare_and_swap_validation_metadata_batch(
            &self,
            changes: &[crate::ValidationMetadataCas],
        ) -> PhantomResult<bool> {
            self.inner
                .compare_and_swap_validation_metadata_batch(changes)
        }
    }

    fn fresh_source_metadata() -> SecretMetadata {
        SecretMetadata {
            created_at: Some(1_000),
            rotated_at: Some(2_000),
            ..SecretMetadata::default()
        }
    }

    fn demote(vault: &FileVault, name: &str) {
        let mut metadata = vault.get_metadata(name).unwrap().unwrap_or_default();
        metadata.vault_mode = crate::metadata::VaultMode::ReadOnly;
        metadata.expires_at = Some(5_000);
        vault.set_metadata(name, metadata).unwrap();
    }

    fn copy_of_source(source: &SecretMetadata) -> InitSecret {
        InitSecret::replace_if_unchanged("COPY", None::<String>, "fixture-value")
            .inheriting_source_protection("SOURCE", Some(source))
    }

    fn assert_no_copy(vault: &dyn VaultBackend) {
        assert!(matches!(
            vault.retrieve("COPY"),
            Err(PhantomError::SecretNotFound(_))
        ));
        assert!(vault.get_metadata("COPY").unwrap().is_none());
    }

    /// The source was demoted to read-only with an expiry after the caller
    /// read the metadata it hands the copy. Inheriting that stale read-write
    /// snapshot would make the copy weaker than its source, so the
    /// transaction refuses before writing anything.
    #[test]
    fn copy_refuses_a_source_demoted_after_its_metadata_was_read() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let read = fresh_source_metadata();
        seed_source(&vault, "SOURCE", "fixture-value", Some(&read));
        demote(&vault, "SOURCE");

        let error =
            commit_init(dir.path(), &vault, vec![copy_of_source(&read)], Vec::new()).unwrap_err();

        assert!(matches!(
            error,
            InitTransactionError::SourceChanged { ref source_name } if source_name == "SOURCE"
        ));
        assert_no_copy(&vault);
    }

    /// A rotation between the caller's metadata read and value read pairs
    /// the new value with the old rotation stamp; a rotation after both reads
    /// leaves the copy holding a retired value. Either way the source no
    /// longer matches what the copy carries, and the copy is refused.
    #[test]
    fn copy_refuses_a_source_rotated_after_it_was_read() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let read = fresh_source_metadata();
        seed_source(&vault, "SOURCE", "fixture-value", Some(&read));
        let mut rotated = read.clone();
        rotated.rotated_at = Some(3_000);
        assert!(vault
            .compare_and_swap_metadata("SOURCE", Some(&read), Some(rotated.clone()))
            .unwrap());

        let stale_stamp = commit_init(dir.path(), &vault, vec![copy_of_source(&read)], Vec::new());
        assert!(matches!(
            stale_stamp,
            Err(InitTransactionError::SourceChanged { .. })
        ));
        assert_no_copy(&vault);

        assert!(vault
            .compare_and_swap("SOURCE", Some("fixture-value"), Some("fixture-rotated"))
            .unwrap());
        let retired_value = commit_init(
            dir.path(),
            &vault,
            vec![copy_of_source(&rotated)],
            Vec::new(),
        );
        assert!(matches!(
            retired_value,
            Err(InitTransactionError::SourceChanged { .. })
        ));
        assert_no_copy(&vault);
    }

    /// The source was demoted mid-commit, after preflight verified it and
    /// after the copy's value was written. The commit-time check under the
    /// same metadata compare-and-swap refuses and rolls the copy back.
    #[test]
    fn copy_refuses_a_source_demoted_during_the_commit() {
        let dir = TempDir::new().unwrap();
        let read = fresh_source_metadata();
        let inner = vault(&dir);
        seed_source(&inner, "SOURCE", "fixture-value", Some(&read));
        let vault = InterleavingVault::new(
            inner,
            "COPY",
            Box::new(|inner: &FileVault| demote(inner, "SOURCE")),
        );

        let error =
            commit_init(dir.path(), &vault, vec![copy_of_source(&read)], Vec::new()).unwrap_err();

        assert!(vault.after_create.lock().unwrap().is_none());
        assert!(matches!(
            error,
            InitTransactionError::SourceChangedDuringCommit { ref source_name, .. }
                if source_name == "SOURCE"
        ));
        assert!(error.to_string().contains("copy source SOURCE changed"));
        // The structured variant keeps the message the generic commit
        // failure carried for this case.
        assert!(error
            .to_string()
            .starts_with("init commit failed at COPY: copy source SOURCE changed"));
        assert!(error
            .to_string()
            .ends_with("retry the copy; all changes were restored"));
        assert_no_copy(&vault);
        assert_eq!(
            vault.get_metadata("SOURCE").unwrap().unwrap().vault_mode,
            crate::metadata::VaultMode::ReadOnly
        );
    }

    /// A source rotated mid-commit after the copy's inherited metadata was
    /// written is caught by the final check before the last file commits;
    /// the copy and its files roll back.
    #[test]
    fn copy_refuses_a_source_rotated_before_the_final_file_commit() {
        let dir = TempDir::new().unwrap();
        let read = fresh_source_metadata();
        let inner = vault(&dir);
        seed_source(&inner, "SOURCE", "fixture-value", Some(&read));
        // Stage the rotation on a later entry's creation, after COPY's
        // inherited metadata is already in place.
        let vault = InterleavingVault::new(
            inner,
            "LATER",
            Box::new(|inner: &FileVault| {
                assert!(inner
                    .compare_and_swap("SOURCE", Some("fixture-value"), Some("fixture-rotated"))
                    .unwrap());
            }),
        );
        let state = dir.path().join("state");

        let error = commit_init(
            dir.path(),
            &vault,
            vec![
                copy_of_source(&read),
                InitSecret::replace_if_unchanged("LATER", None::<String>, "fixture-later"),
            ],
            vec![
                InitFile::replace_if_unchanged(&state, None::<Vec<u8>>, b"copied".to_vec())
                    .commit_last(),
            ],
        )
        .unwrap_err();

        assert!(vault.after_create.lock().unwrap().is_none());
        assert!(matches!(
            error,
            InitTransactionError::SourceChangedDuringCommit { ref source_name, .. }
                if source_name == "SOURCE"
        ));
        assert_no_copy(&vault);
        assert!(!vault.exists("LATER").unwrap());
        assert!(!state.exists());
    }

    /// A cross-project copy verifies its source in the source project's
    /// vault: an unchanged source copies with its exact protection, a
    /// source demoted after it was read is refused.
    #[test]
    fn copy_from_a_separate_source_vault_is_held_to_the_read_source() {
        let source_dir = TempDir::new().unwrap();
        let source = vault(&source_dir);
        let read = fresh_source_metadata();
        seed_source(&source, "SOURCE", "fixture-value", Some(&read));
        let dir = TempDir::new().unwrap();
        let target = vault(&dir);

        commit_init_with_source_vault(
            dir.path(),
            &target,
            source_dir.path(),
            &source,
            vec![copy_of_source(&read)],
            Vec::new(),
        )
        .unwrap();
        assert_eq!(target.get_metadata("COPY").unwrap(), Some(read.clone()));

        // The binding resolves in the source vault (no destination vault
        // holds SOURCE): a demotion there refuses the next copy.
        let other_dir = TempDir::new().unwrap();
        let other = vault(&other_dir);
        demote(&source, "SOURCE");
        let error = commit_init_with_source_vault(
            other_dir.path(),
            &other,
            source_dir.path(),
            &source,
            vec![copy_of_source(&read)],
            Vec::new(),
        )
        .unwrap_err();
        assert!(matches!(error, InitTransactionError::SourceChanged { .. }));
        assert_no_copy(&other);
    }

    /// A cross-project source demoted mid-commit, after the copy's value is
    /// written, is caught right after the inherited metadata write.
    #[test]
    fn copy_from_a_separate_source_vault_refuses_a_mid_commit_demotion() {
        let source_dir = TempDir::new().unwrap();
        let source = vault(&source_dir);
        let read = fresh_source_metadata();
        seed_source(&source, "SOURCE", "fixture-value", Some(&read));
        let source_handle = vault(&source_dir);
        let dir = TempDir::new().unwrap();
        let target = InterleavingVault::new(
            vault(&dir),
            "COPY",
            Box::new(move |_: &FileVault| demote(&source_handle, "SOURCE")),
        );

        let error = commit_init_with_source_vault(
            dir.path(),
            &target,
            source_dir.path(),
            &source,
            vec![copy_of_source(&read)],
            Vec::new(),
        )
        .unwrap_err();

        assert!(target.after_create.lock().unwrap().is_none());
        assert!(matches!(
            error,
            InitTransactionError::SourceChangedDuringCommit { ref source_name, .. }
                if source_name == "SOURCE"
        ));
        assert_no_copy(&target);
    }

    fn vault_at(path: &Path) -> FileVault {
        FileVault::new(
            &path.canonicalize().unwrap(),
            "init-test",
            "passphrase".to_string(),
        )
        .unwrap()
    }

    /// A cooperating writer on the source project (one that takes the source
    /// project's transaction lock, as every Phantom writer does) cannot land
    /// a change while a cross-project copy is committing: it waits until the
    /// copy has committed, so the copy carries exactly the source it read and
    /// the writer's change lands afterwards.
    #[test]
    fn cross_project_copy_holds_the_source_project_lock_until_it_commits() {
        let source_dir = TempDir::new().unwrap();
        let source = vault(&source_dir);
        let read = fresh_source_metadata();
        seed_source(&source, "SOURCE", "fixture-value", Some(&read));
        let dir = TempDir::new().unwrap();

        let writer_project = source_dir.path().to_path_buf();
        let writer_vault = vault(&source_dir);
        let writer: std::sync::Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>> =
            Default::default();
        let writer_slot = std::sync::Arc::clone(&writer);
        let writer_entered_during_commit =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let entered_flag = std::sync::Arc::clone(&writer_entered_during_commit);
        let target = InterleavingVault::new(
            vault(&dir),
            "COPY",
            Box::new(move |_: &FileVault| {
                let (progress, progress_signal) = std::sync::mpsc::channel();
                let handle = std::thread::spawn(move || {
                    let _lock = acquire_project_transaction_lock(&writer_project).unwrap();
                    let _ = progress.send("locked");
                    demote(&writer_vault, "SOURCE");
                    let _ = progress.send("landed");
                });
                *writer_slot.lock().unwrap() = Some(handle);
                // Without the source lock the writer gets in at once; let
                // its change land mid-commit (the vault KDF is slow in debug
                // builds, so wait for the write itself without a tight bound).
                let locked = progress_signal
                    .recv_timeout(std::time::Duration::from_millis(750))
                    .is_ok();
                if locked {
                    let _ = progress_signal.recv_timeout(std::time::Duration::from_secs(60));
                }
                entered_flag.store(locked, Ordering::SeqCst);
            }),
        );

        let committed = commit_init_with_source_vault(
            dir.path(),
            &target,
            source_dir.path(),
            &source,
            vec![copy_of_source(&read)],
            Vec::new(),
        )
        .is_ok();
        let handle = writer.lock().unwrap().take();
        handle.expect("writer was started").join().unwrap();

        assert!(!writer_entered_during_commit.load(Ordering::SeqCst));
        assert!(committed);
        assert_eq!(target.get_metadata("COPY").unwrap(), Some(read));
        // The writer ran after the copy released the source project.
        assert_eq!(
            source.get_metadata("SOURCE").unwrap().unwrap().vault_mode,
            crate::metadata::VaultMode::ReadOnly
        );
    }

    /// Two copies in opposite directions (A into B and B into A) each hold
    /// both projects' locks, taken in one global order, so they serialize
    /// and both complete instead of deadlocking.
    #[test]
    fn opposite_direction_cross_project_copies_do_not_deadlock() {
        let first = TempDir::new().unwrap();
        let second = TempDir::new().unwrap();
        let read = fresh_source_metadata();
        seed_source(&vault(&first), "SOURCE", "fixture-value", Some(&read));
        seed_source(&vault(&second), "SOURCE", "fixture-value", Some(&read));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

        let copier = |into: PathBuf, from: PathBuf| {
            let barrier = std::sync::Arc::clone(&barrier);
            let read = read.clone();
            move || {
                let source = vault_at(&from);
                barrier.wait();
                (0..3)
                    .map(|round| {
                        // Hold both locks a little while so the opposite
                        // copy is waiting on them mid-commit.
                        let target = InterleavingVault::new(
                            vault_at(&into),
                            &format!("COPY_{round}"),
                            Box::new(|_: &FileVault| {
                                std::thread::sleep(std::time::Duration::from_millis(25))
                            }),
                        );
                        commit_init_with_source_vault(
                            &into,
                            &target,
                            &from,
                            &source,
                            vec![InitSecret::replace_if_unchanged(
                                format!("COPY_{round}"),
                                None::<String>,
                                "fixture-value",
                            )
                            .inheriting_source_protection("SOURCE", Some(&read))],
                            Vec::new(),
                        )
                        .is_ok()
                    })
                    .collect::<Vec<_>>()
            }
        };
        let forward = copier(first.path().to_path_buf(), second.path().to_path_buf());
        let backward = copier(second.path().to_path_buf(), first.path().to_path_buf());

        let outcomes =
            crate::test_support::finishes_within(std::time::Duration::from_secs(120), move || {
                let forward = std::thread::spawn(forward);
                let backward = std::thread::spawn(backward);
                (forward.join().unwrap(), backward.join().unwrap())
            });

        assert_eq!(outcomes, (vec![true; 3], vec![true; 3]));
        for round in 0..3 {
            let name = format!("COPY_{round}");
            assert_eq!(
                vault(&first).get_metadata(&name).unwrap(),
                Some(read.clone())
            );
            assert_eq!(
                vault(&second).get_metadata(&name).unwrap(),
                Some(read.clone())
            );
        }
    }

    /// A copy whose source directory is the destination project (here by a
    /// different spelling) takes that project's single lock once instead of
    /// waiting on itself.
    #[test]
    fn cross_project_copy_within_one_project_takes_its_lock_once() {
        let dir = TempDir::new().unwrap();
        let read = fresh_source_metadata();
        seed_source(&vault(&dir), "SOURCE", "fixture-value", Some(&read));
        let project = dir.path().to_path_buf();
        let spelling = dir.path().join(".");

        let committed =
            crate::test_support::finishes_within(std::time::Duration::from_secs(60), move || {
                let destination = vault_at(&project);
                let source = vault_at(&project);
                commit_init_with_source_vault(
                    &project,
                    &destination,
                    &spelling,
                    &source,
                    vec![copy_of_source(&read)],
                    Vec::new(),
                )
                .is_ok()
            });

        assert!(committed);
        assert_eq!(
            vault(&dir).get_metadata("COPY").unwrap(),
            Some(fresh_source_metadata())
        );
    }

    /// A copy of an entry the same transaction writes cannot be held to its
    /// read-time state; the transaction refuses it before any write.
    #[test]
    fn copy_of_an_entry_the_transaction_writes_is_refused() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let read = fresh_source_metadata();
        seed_source(&vault, "SOURCE", "fixture-value", Some(&read));

        let error = commit_init(
            dir.path(),
            &vault,
            vec![
                copy_of_source(&read),
                InitSecret::replace_if_unchanged(
                    "SOURCE",
                    Some("fixture-value"),
                    "fixture-rotated",
                ),
            ],
            Vec::new(),
        )
        .unwrap_err();

        assert!(matches!(error, InitTransactionError::Preflight { .. }));
        assert_no_copy(&vault);
        assert_eq!(vault.retrieve("SOURCE").unwrap().as_str(), "fixture-value");
    }

    /// A duplicated value must keep its source's rotation age: the created
    /// entry carries the source's `created_at`/`rotated_at`, not "now".
    #[test]
    fn created_entry_inherits_the_source_rotation_anchor() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let source = SecretMetadata {
            created_at: Some(1_000),
            rotated_at: Some(2_000),
            ..SecretMetadata::default()
        };
        seed_source(&vault, "SOURCE_A", "fixture-a", Some(&source));
        seed_source(&vault, "SOURCE_B", "fixture-b", None);
        commit_init(
            dir.path(),
            &vault,
            vec![
                InitSecret::replace_if_unchanged("COPY_A", None::<String>, "fixture-a")
                    .inheriting_source_protection("SOURCE_A", Some(&source)),
                InitSecret::replace_if_unchanged("COPY_B", None::<String>, "fixture-b")
                    .inheriting_source_protection("SOURCE_B", None),
                InitSecret::new("PLAIN", "fixture-c"),
            ],
            Vec::new(),
        )
        .unwrap();

        let copied = vault.get_metadata("COPY_A").unwrap().unwrap();
        assert_eq!(copied.created_at, Some(1_000));
        assert_eq!(copied.rotated_at, Some(2_000));
        let unknown = vault.get_metadata("COPY_B").unwrap().unwrap_or_default();
        assert_eq!((unknown.created_at, unknown.rotated_at), (None, None));
        let plain = vault.get_metadata("PLAIN").unwrap().unwrap();
        assert!(plain.created_at.is_some_and(|created| created > 2_000));
    }

    /// A duplicated value must be no less protected than its source: the
    /// created entry carries the source's expiry, TTL policy and read-only
    /// mode, not the backend's fresh read-write defaults.
    #[test]
    fn created_entry_inherits_the_source_protective_metadata() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        let source = SecretMetadata {
            created_at: Some(1_000),
            rotated_at: Some(2_000),
            expires_at: Some(3_000),
            rotation_policy: Some(crate::RotationPolicy {
                days_ttl: 30,
                auto_rotate: false,
            }),
            vault_mode: crate::metadata::VaultMode::ReadOnly,
        };
        seed_source(&vault, "SOURCE_A", "fixture-a", Some(&source));
        commit_init(
            dir.path(),
            &vault,
            vec![
                InitSecret::replace_if_unchanged("COPY_A", None::<String>, "fixture-a")
                    .inheriting_source_protection("SOURCE_A", Some(&source)),
            ],
            Vec::new(),
        )
        .unwrap();

        let copied = vault.get_metadata("COPY_A").unwrap().unwrap_or_default();
        assert_eq!(copied, source);
        assert!(vault.retrieve_for_injection("COPY_A").is_err());
    }

    #[test]
    fn inherited_protection_is_refused_for_an_existing_entry() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        vault.store("EXISTING", "fixture-old").unwrap();
        seed_source(&vault, "SOURCE", "fixture-new", None);
        let before = vault.get_metadata("EXISTING").unwrap();
        let error = commit_init(
            dir.path(),
            &vault,
            vec![
                InitSecret::replace_if_unchanged("EXISTING", Some("fixture-old"), "fixture-new")
                    .inheriting_source_protection("SOURCE", None),
            ],
            Vec::new(),
        )
        .unwrap_err();

        assert!(matches!(error, InitTransactionError::Preflight { .. }));
        assert!(vault.exists("EXISTING").unwrap());
        assert_eq!(vault.get_metadata("EXISTING").unwrap(), before);
    }

    #[test]
    fn unreceipted_directory_effect_forces_incomplete_rollback() {
        let mut created = BTreeMap::new();
        let mut unresolved = false;
        let mut namespace_durability_verified = true;
        let error = record_directory_creation(
            Path::new("nested"),
            AnchoredDirectoryCreation::CommittedButUncertain {
                receipt: None,
                error: std::io::Error::other("injected post-create uncertainty"),
            },
            &mut created,
            &mut unresolved,
            &mut namespace_durability_verified,
        )
        .unwrap_err();

        assert!(error
            .to_string()
            .contains("injected post-create uncertainty"));
        assert!(unresolved);
        assert!(namespace_durability_verified);
        assert!(created.is_empty());
        assert!(!rollback_directories(created, unresolved));
    }

    #[test]
    fn verified_durability_uncertainty_is_success_and_is_machine_readable() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("state");
        let vault = vault(&dir);

        let receipt = commit_init_with(
            dir.path(),
            &vault,
            Vec::new(),
            vec![InitFile::replace(&target, b"committed".to_vec())],
            &VerifiedButDurabilityUncertainWriter,
        )
        .unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"committed");
        assert_eq!(receipt.file_paths, vec![target]);
        assert!(!receipt.namespace_durability_verified);
    }

    #[cfg(windows)]
    #[test]
    fn windows_init_mutation_succeeds_with_unverified_durability_receipt() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join(".phantom.toml");
        let vault = vault(&dir);

        let receipt = commit_init(
            dir.path(),
            &vault,
            vec![InitSecret::replace_if_unchanged(
                "API_KEY",
                None::<String>,
                "provider-value",
            )],
            vec![InitFile::replace(&target, b"[phantom]\n".to_vec())],
        )
        .unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"[phantom]\n");
        assert_eq!(
            vault.retrieve("API_KEY").unwrap().as_str(),
            "provider-value"
        );
        assert!(!receipt.namespace_durability_verified);
    }

    #[test]
    fn windows_directory_rollback_closes_no_delete_handles_first() {
        let source = include_str!("init_transaction.rs");
        let rollback = source
            .find("let files_ok = rollback_files(&mut file_snapshots);")
            .expect("file rollback must run first");
        let release = source[rollback..]
            .find("release_file_capabilities(&mut file_snapshots);")
            .map(|offset| rollback + offset)
            .expect("retained file capabilities must be released");
        let directories = source[release..]
            .find("rollback_directories(created_directories")
            .map(|offset| release + offset)
            .expect("directory rollback must run after handle release");
        assert!(rollback < release && release < directories);

        let core_source = include_str!("../../phantom-core/src/fs/anchored.rs");
        assert!(core_source.contains("Intentionally omit FILE_SHARE_DELETE"));
    }

    #[test]
    fn outside_project_file_is_rejected_without_effect() {
        let project = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let target = outside.path().join("owner");
        std::fs::write(&target, b"preserve").unwrap();
        let vault_dir = TempDir::new().unwrap();
        let vault = vault(&vault_dir);

        let error = commit_init(
            project.path(),
            &vault,
            Vec::new(),
            vec![InitFile::replace(&target, b"overwrite".to_vec())],
        )
        .unwrap_err();

        assert!(matches!(error, InitTransactionError::Preflight { .. }));
        assert!(error.to_string().contains("outside canonical project root"));
        assert_eq!(std::fs::read(target).unwrap(), b"preserve");
    }

    #[test]
    fn shared_created_parent_is_rolled_back_once() {
        let project = TempDir::new().unwrap();
        let vault_dir = TempDir::new().unwrap();
        let vault = vault(&vault_dir);
        let writer = FailingWriter {
            calls: AtomicUsize::new(0),
            fail: 2,
        };

        let error = commit_init_with(
            project.path(),
            &vault,
            Vec::new(),
            vec![
                InitFile::replace(project.path().join("nested/first"), b"first".to_vec()),
                InitFile::replace(project.path().join("nested/second"), b"second".to_vec()),
            ],
            &writer,
        )
        .unwrap_err();

        assert!(matches!(error, InitTransactionError::Commit { .. }));
        assert!(!project.path().join("nested").exists());
    }

    #[cfg(unix)]
    #[test]
    fn root_swap_between_snapshot_and_commit_never_touches_decoy() {
        let container = TempDir::new().unwrap();
        let original = container.path().join("project");
        let moved = container.path().join("moved");
        std::fs::create_dir(&original).unwrap();
        std::fs::write(original.join("state"), b"before").unwrap();
        let vault_dir = TempDir::new().unwrap();
        let vault = vault(&vault_dir);

        commit_init_with(
            &original,
            &vault,
            Vec::new(),
            vec![InitFile::replace(
                original.join("state"),
                b"committed".to_vec(),
            )],
            &SwapRootBeforeWrite {
                original: original.clone(),
                moved: moved.clone(),
            },
        )
        .unwrap();

        assert_eq!(std::fs::read(moved.join("state")).unwrap(), b"committed");
        assert_eq!(std::fs::read(original.join("state")).unwrap(), b"decoy");
    }

    #[cfg(unix)]
    #[test]
    fn rollback_after_root_swap_restores_retained_tree_and_preserves_decoy() {
        let container = TempDir::new().unwrap();
        let original = container.path().join("project");
        let moved = container.path().join("moved");
        std::fs::create_dir(&original).unwrap();
        std::fs::write(original.join("first"), b"before-first").unwrap();
        std::fs::write(original.join("second"), b"before-second").unwrap();
        let vault_dir = TempDir::new().unwrap();
        let vault = vault(&vault_dir);

        let error = commit_init_with(
            &original,
            &vault,
            Vec::new(),
            vec![
                InitFile::replace(original.join("first"), b"after-first".to_vec()),
                InitFile::replace(original.join("second"), b"after-second".to_vec()),
            ],
            &SwapAfterFirstThenFailSecond {
                calls: AtomicUsize::new(0),
                original: original.clone(),
                moved: moved.clone(),
            },
        )
        .unwrap_err();

        assert!(matches!(error, InitTransactionError::Commit { .. }));
        assert_eq!(std::fs::read(moved.join("first")).unwrap(), b"before-first");
        assert_eq!(
            std::fs::read(moved.join("second")).unwrap(),
            b"before-second"
        );
        assert_eq!(
            std::fs::read(original.join("first")).unwrap(),
            b"decoy-first"
        );
        assert_eq!(
            std::fs::read(original.join("second")).unwrap(),
            b"decoy-second"
        );
    }

    #[test]
    fn nth_vault_store_failure_restores_existing_and_deletes_new_entries() {
        let dir = TempDir::new().unwrap();
        let env = dir.path().join(".env");
        std::fs::write(&env, b"A=old\nB=plain\n").unwrap();
        let inner = vault(&dir);
        inner.store("A", "prior").unwrap();
        let prior_metadata = inner.get_metadata("A").unwrap();
        let prior_validation = inner.get_validation_metadata("A").unwrap();
        let failing = FailingVault {
            inner,
            stores: AtomicUsize::new(0),
            fail_store: 2,
        };
        let error = commit_init(
            dir.path(),
            &failing,
            vec![InitSecret::new("A", "new-a"), InitSecret::new("B", "new-b")],
            vec![InitFile::replace(&env, b"A=phm_a\nB=phm_b\n".to_vec())],
        )
        .unwrap_err();
        assert!(
            matches!(error, InitTransactionError::Commit { .. }),
            "unexpected error: {error:?}"
        );
        assert_eq!(failing.retrieve("A").unwrap().as_str(), "prior");
        assert_eq!(failing.get_metadata("A").unwrap(), prior_metadata);
        assert_eq!(
            failing.get_validation_metadata("A").unwrap(),
            prior_validation
        );
        assert!(!failing.exists("B").unwrap());
        assert_eq!(std::fs::read(&env).unwrap(), b"A=old\nB=plain\n");
    }

    #[test]
    fn every_file_boundary_rolls_back_vault_and_prior_files() {
        for fail in 1..=5 {
            let dir = TempDir::new().unwrap();
            let paths = [
                dir.path().join(".env"),
                dir.path().join(".phantom.toml"),
                dir.path().join(".env.example"),
                dir.path().join("hooks/pre-commit"),
                dir.path().join("CLAUDE.md"),
            ];
            std::fs::write(&paths[0], b"KEY=plain\n").unwrap();
            let vault = vault(&dir);
            let writer = FailingWriter {
                calls: AtomicUsize::new(0),
                fail,
            };
            let error = commit_init_with(
                dir.path(),
                &vault,
                vec![InitSecret::new("KEY", "plain")],
                vec![
                    InitFile::replace(&paths[0], b"KEY=phm_token\n".to_vec()).commit_last(),
                    InitFile::replace(&paths[1], b"[phantom]\n".to_vec()),
                    InitFile::replace(&paths[2], b"KEY=\n".to_vec()),
                    InitFile::replace(&paths[3], b"#!/bin/sh\nphantom check\n".to_vec())
                        .executable(true),
                    InitFile::replace(&paths[4], b"# Guidance\n".to_vec()),
                ],
                &writer,
            )
            .unwrap_err();
            assert!(matches!(error, InitTransactionError::Commit { .. }));
            assert!(!vault.exists("KEY").unwrap());
            assert_eq!(std::fs::read(&paths[0]).unwrap(), b"KEY=plain\n");
            for path in &paths[1..] {
                assert!(!path.exists(), "{} survived rollback", path.display());
            }
            assert!(!dir.path().join("hooks").exists());
        }
    }

    #[test]
    fn success_is_retry_idempotent_and_debug_output_is_value_free() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join(".env");
        std::fs::write(&file, b"KEY=plain-secret-value\n").unwrap();
        let vault = vault(&dir);
        let run = || {
            commit_init(
                dir.path(),
                &vault,
                vec![InitSecret::new("KEY", "plain-secret-value")],
                vec![InitFile::replace(&file, b"KEY=phm_token\n".to_vec())],
            )
        };
        run().unwrap();
        run().unwrap();
        assert_eq!(
            vault.retrieve("KEY").unwrap().as_str(),
            "plain-secret-value"
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"KEY=phm_token\n");
        let debug = format!("{:?}", InitSecret::new("KEY", "plain-secret-value"));
        assert!(!debug.contains("plain-secret-value"));

        let debug_path = dir.path().join("debug.env");
        std::fs::write(&debug_path, b"KEY=plain-secret-value\n").unwrap();
        let anchor = TrustedAnchor::open(dir.path()).unwrap();
        let reviewed = anchor.target("debug.env").unwrap().read_regular().unwrap();
        let file_debug = format!(
            "{:?}",
            InitFile::replace_if_exact_snapshot(
                &debug_path,
                reviewed.as_ref(),
                b"replacement-secret-value".to_vec(),
            )
        );
        assert!(!file_debug.contains("plain-secret-value"));
        assert!(!file_debug.contains("replacement-secret-value"));
    }

    #[test]
    fn exact_absent_before_image_never_overwrites_a_concurrent_create() {
        let dir = TempDir::new().unwrap();
        let vault = vault(&dir);
        // The caller reviewed an absent destination, then another writer
        // created it before this transaction acquired the project lock.
        vault.store("TARGET", "concurrent-owner").unwrap();

        let error = commit_init(
            dir.path(),
            &vault,
            vec![InitSecret::replace_if_unchanged(
                "TARGET",
                None::<String>,
                "imported-value",
            )],
            Vec::new(),
        )
        .unwrap_err();

        assert!(matches!(
            error,
            InitTransactionError::ConcurrentChange { .. }
        ));
        assert_eq!(
            vault.retrieve("TARGET").unwrap().as_str(),
            "concurrent-owner"
        );
    }

    #[test]
    fn exact_transactions_roll_back_prior_creates_when_a_later_cas_fails() {
        let dir = TempDir::new().unwrap();
        let failing = FailingVault {
            inner: vault(&dir),
            stores: AtomicUsize::new(0),
            fail_store: 2,
        };

        let error = commit_init(
            dir.path(),
            &failing,
            vec![
                InitSecret::replace_if_unchanged("A", None::<String>, "one"),
                InitSecret::replace_if_unchanged("B", None::<String>, "two"),
            ],
            Vec::new(),
        )
        .unwrap_err();

        assert!(matches!(error, InitTransactionError::Commit { .. }));
        assert!(!failing.exists("A").unwrap());
        assert!(!failing.exists("B").unwrap());
    }

    #[test]
    fn exact_transaction_rolls_back_vault_when_final_file_write_fails() {
        let dir = TempDir::new().unwrap();
        let env = dir.path().join(".env");
        std::fs::write(&env, b"BEFORE=reviewed\n").unwrap();
        let vault = vault(&dir);
        let writer = FailingWriter {
            calls: AtomicUsize::new(0),
            fail: 1,
        };

        let error = commit_init_with(
            dir.path(),
            &vault,
            vec![InitSecret::replace_if_unchanged(
                "TARGET",
                None::<String>,
                "provider-value",
            )],
            vec![InitFile::replace_if_unchanged(
                &env,
                Some(b"BEFORE=reviewed\n".to_vec()),
                b"TARGET=phm_token\n".to_vec(),
            )
            .commit_last()],
            &writer,
        )
        .unwrap_err();

        assert!(matches!(error, InitTransactionError::Commit { .. }));
        assert!(!vault.exists("TARGET").unwrap());
        assert_eq!(std::fs::read(&env).unwrap(), b"BEFORE=reviewed\n");
    }

    #[test]
    fn exact_file_before_image_rejects_concurrent_replacement_without_vault_changes() {
        let dir = TempDir::new().unwrap();
        let env = dir.path().join(".env");
        std::fs::write(&env, b"BEFORE=reviewed\n").unwrap();
        let vault = vault(&dir);
        std::fs::write(&env, b"OWNER=concurrent\n").unwrap();

        let error = commit_init(
            dir.path(),
            &vault,
            vec![InitSecret::replace_if_unchanged(
                "TARGET",
                None::<String>,
                "imported-value",
            )],
            vec![InitFile::replace_if_unchanged(
                &env,
                Some(b"BEFORE=reviewed\n".to_vec()),
                b"TARGET=phm_token\n".to_vec(),
            )],
        )
        .unwrap_err();

        assert!(matches!(
            error,
            InitTransactionError::ConcurrentChange { .. }
        ));
        assert!(!vault.exists("TARGET").unwrap());
        assert_eq!(std::fs::read(&env).unwrap(), b"OWNER=concurrent\n");
    }

    #[cfg(unix)]
    #[test]
    fn exact_snapshot_rejects_byte_identical_file_decoy_without_vault_changes() {
        let dir = TempDir::new().unwrap();
        let env = dir.path().join(".env");
        let moved = dir.path().join(".env.reviewed");
        let plaintext = b"TARGET=provider-value\n";
        std::fs::write(&env, plaintext).unwrap();
        let anchor = TrustedAnchor::open(dir.path()).unwrap();
        let reviewed = anchor
            .target(".env")
            .unwrap()
            .read_regular()
            .unwrap()
            .unwrap();
        let vault = vault(&dir);
        let file = InitFile::replace_if_exact_snapshot(
            &env,
            Some(&reviewed),
            b"TARGET=phm_token\n".to_vec(),
        )
        .commit_last();

        std::fs::rename(&env, &moved).unwrap();
        std::fs::write(&env, plaintext).unwrap();

        let error = commit_init(
            dir.path(),
            &vault,
            vec![InitSecret::replace_if_unchanged(
                "TARGET",
                None::<String>,
                "provider-value",
            )],
            vec![file],
        )
        .unwrap_err();

        assert!(matches!(
            error,
            InitTransactionError::ConcurrentChange { .. }
        ));
        assert!(!vault.exists("TARGET").unwrap());
        assert_eq!(std::fs::read(&env).unwrap(), plaintext);
        assert_eq!(std::fs::read(&moved).unwrap(), plaintext);
    }

    #[cfg(unix)]
    #[test]
    fn exact_snapshot_rejects_permission_drift_without_vault_changes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let env = dir.path().join(".env");
        std::fs::write(&env, b"TARGET=provider-value\n").unwrap();
        std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o600)).unwrap();
        let anchor = TrustedAnchor::open(dir.path()).unwrap();
        let reviewed = anchor
            .target(".env")
            .unwrap()
            .read_regular()
            .unwrap()
            .unwrap();
        let vault = vault(&dir);
        let file = InitFile::replace_if_exact_snapshot(
            &env,
            Some(&reviewed),
            b"TARGET=phm_token\n".to_vec(),
        );

        std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o640)).unwrap();

        let error = commit_init(
            dir.path(),
            &vault,
            vec![InitSecret::replace_if_unchanged(
                "TARGET",
                None::<String>,
                "provider-value",
            )],
            vec![file],
        )
        .unwrap_err();

        assert!(matches!(
            error,
            InitTransactionError::ConcurrentChange { .. }
        ));
        assert!(!vault.exists("TARGET").unwrap());
        assert_eq!(
            std::fs::metadata(&env).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn delete_rollback_restores_value_and_exact_metadata_after_late_file_failure() {
        let dir = tempfile::tempdir().unwrap();
        let vault = vault(&dir);
        vault.store("A", "one").unwrap();
        let mut metadata = vault.get_metadata("A").unwrap().unwrap();
        metadata.expires_at = Some(42);
        vault.set_metadata("A", metadata.clone()).unwrap();
        let validation = ValidationMetadata::mark_valid("test");
        vault
            .set_validation_metadata("A", validation.clone())
            .unwrap();
        let target = dir.path().join("managed.env");
        phantom_core::fs::atomic_write(&target, b"A=phm_before\n").unwrap();

        let error = commit_init_with(
            dir.path(),
            &vault,
            vec![InitSecret::delete_if_unchanged("A", "one")],
            vec![InitFile::replace_if_unchanged(
                &target,
                Some(b"A=phm_before\n".to_vec()),
                b"".to_vec(),
            )
            .commit_last()],
            &FailingWriter {
                calls: AtomicUsize::new(0),
                fail: 1,
            },
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                InitTransactionError::Commit { .. }
                    | InitTransactionError::RollbackIncomplete { .. }
            ),
            "unexpected delete rollback error: {error:?}"
        );
        assert_eq!(vault.retrieve("A").unwrap().as_str(), "one");
        assert_eq!(vault.get_metadata("A").unwrap(), Some(metadata));
        assert_eq!(
            vault.get_validation_metadata_exact("A").unwrap(),
            Some(validation)
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"A=phm_before\n");
    }

    #[test]
    fn replacement_drops_stale_verdict_and_rollback_restores_it() {
        let dir = tempfile::tempdir().unwrap();
        let vault = vault(&dir);
        vault.store("A", "one").unwrap();
        let validation = ValidationMetadata::mark_valid("test");
        vault
            .set_validation_metadata("A", validation.clone())
            .unwrap();

        // A late file failure rolls the replacement back, verdict included.
        let target = dir.path().join("managed.env");
        phantom_core::fs::atomic_write(&target, b"A=phm_before\n").unwrap();
        let error = commit_init_with(
            dir.path(),
            &vault,
            vec![InitSecret::replace_if_unchanged("A", Some("one"), "two")],
            vec![InitFile::replace_if_unchanged(
                &target,
                Some(b"A=phm_before\n".to_vec()),
                b"A=phm_after\n".to_vec(),
            )
            .commit_last()],
            &FailingWriter {
                calls: AtomicUsize::new(0),
                fail: 1,
            },
        )
        .unwrap_err();
        assert!(
            matches!(error, InitTransactionError::Commit { .. }),
            "unexpected replacement rollback error: {error:?}"
        );
        assert_eq!(vault.retrieve("A").unwrap().as_str(), "one");
        assert_eq!(
            vault.get_validation_metadata_exact("A").unwrap(),
            Some(validation)
        );

        // A committed replacement no longer carries the old verdict.
        commit_init(
            dir.path(),
            &vault,
            vec![InitSecret::replace_if_unchanged("A", Some("one"), "two")],
            vec![],
        )
        .unwrap();
        assert_eq!(vault.retrieve("A").unwrap().as_str(), "two");
        assert_eq!(vault.get_validation_metadata_exact("A").unwrap(), None);
    }

    #[test]
    fn ambiguous_successful_write_is_detected_and_restored() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join(".env");
        std::fs::write(&file, b"KEY=plain\n").unwrap();
        let vault = vault(&dir);

        let error = commit_init_with(
            dir.path(),
            &vault,
            vec![InitSecret::new("KEY", "plain")],
            vec![InitFile::replace(&file, b"KEY=phm_token\n".to_vec())],
            &WriteThenFail,
        )
        .unwrap_err();

        assert!(matches!(error, InitTransactionError::Commit { .. }));
        assert_eq!(std::fs::read(&file).unwrap(), b"KEY=plain\n");
        assert!(!vault.exists("KEY").unwrap());
    }

    #[test]
    fn ambiguous_concurrent_file_is_never_overwritten_by_rollback() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join(".env");
        std::fs::write(&file, b"KEY=plain\n").unwrap();
        let vault = vault(&dir);

        let error = commit_init_with(
            dir.path(),
            &vault,
            vec![InitSecret::new("KEY", "plain")],
            vec![InitFile::replace(&file, b"KEY=phm_token\n".to_vec())],
            &ConcurrentWriter,
        )
        .unwrap_err();

        assert!(matches!(
            error,
            InitTransactionError::RollbackIncomplete { .. }
        ));
        assert_eq!(std::fs::read(&file).unwrap(), b"CONCURRENT=owner\n");
        assert!(!vault.exists("KEY").unwrap());
    }
}
