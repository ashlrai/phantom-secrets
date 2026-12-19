//! Conversation-native workspace inspection primitives for Phantom.
//!
//! Workspace discovery remains value-blind: public plans and receipts contain
//! only paths, key names, classifications, hashes, and normalized identity
//! hints. The transaction engine can atomically apply the value-free filesystem
//! portion of an exactly re-inspected plan. Vault-dependent actions are handled
//! only through an explicit transaction participant and are otherwise reported
//! as deferred.

mod capability;
mod discovery;
mod plan;
mod transaction;

pub use capability::{
    build_capability_card, AuthorityState, CapabilityCard, CapabilityScope,
    CompatibilityCatalogNotice, HardNo,
};
pub use discovery::{
    inspect_workspace, workspace_fingerprint, EnvFileObservation, GitIdentity, GitRemoteIdentity,
    PlaceHint, PlaceHintConfidence, WorkspaceInspection,
};
pub use plan::{build_setup_plan, SetupAction, SetupActionKind, SetupPlan};
pub use transaction::{
    apply_setup_plan, apply_setup_plan_durable, build_sealed_setup_plan, clear_setup_plan_journal,
    recover_setup_plan_journal, rollback_workspace, ActionOutcome, ActionOutcomeState,
    DurableJournalConfig, FileChangeReceipt, JournalRecovery, NoopSetupParticipant,
    ParticipantError, ParticipantFileMutation, ParticipantPreparation, PlanSealKey,
    SealedSetupPlan, SetupTransaction, SetupTransactionParticipant, SetupTransactionReceipt,
    WorkspaceSnapshot,
};

use std::path::PathBuf;

/// Errors produced while inspecting or planning a workspace.
///
/// Every variant carries what happened, why, and the next step, because they
/// are the message a user sees from `phantom workspace plan|apply|status`
/// and from the `phantom_setup_workspace` MCP tool.
#[derive(Debug, thiserror::Error)]
pub enum WorkspaceError {
    #[error("workspace root is not a directory: {0}. Run `phantom workspace plan` from inside the project directory, or point the caller at a plain directory.")]
    RootNotDirectory(PathBuf),
    #[error("failed to inspect {path}: {source}. Check the path exists and is readable (`ls -ld {path}`), then retry.")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to serialize value-blind workspace state: {0}. No workspace files were changed; re-run the command, and if it repeats this is a Phantom bug.")]
    Serialization(#[from] serde_json::Error),
    #[error("the approved setup plan is internally inconsistent, so nothing was applied. Rebuild it with `phantom workspace plan` and approve the fresh request; if a fresh plan also fails, run `phantom doctor`.")]
    InvalidPlan,
    #[error("the workspace changed after this plan was approved (approved plan {approved_plan_id}, current state {current_plan_id}); applying it could overwrite work done since review. Re-run `phantom workspace plan` to seal a fresh plan, then apply the new request id.")]
    PlanDrift {
        approved_plan_id: String,
        current_plan_id: String,
    },
    #[error("unsafe transaction target: {0}. Setup only writes regular files inside the workspace; this path is a symlink, escapes the workspace, or is not a regular file. Move or remove it, then re-run `phantom workspace plan`.")]
    UnsafeTarget(PathBuf),
    #[error("the setup participant failed during {stage} ({code}), so the transaction stopped and every committed change was restored. Fix the cause, then re-run `phantom workspace apply` for the same request.")]
    Participant {
        stage: &'static str,
        code: &'static str,
    },
    #[error("setup failed partway and rollback could not restore every file, so some changes may still be in place. Re-run `phantom workspace apply` for the same request so the recovery journal can finish the rollback, or reconcile the workspace manually.")]
    RollbackIncomplete,
    #[error("cannot roll back {0} because it changed after setup applied it; another process or an editor wrote to it. Review and reconcile that file, then re-run `phantom workspace apply` to continue recovery.")]
    RollbackDrift(PathBuf),
    #[error("the workspace recovery journal failed authentication or is invalid, so the interrupted transaction cannot be trusted or rolled back automatically. If no changes were applied, start fresh with `phantom workspace plan`; otherwise reconcile the workspace files manually.")]
    InvalidJournal,
    #[error("this recovery journal belongs to a different request or plan, so it was not used. Re-run `phantom workspace plan` to create a fresh request and journal.")]
    JournalMismatch,
    #[error("atomic workspace mutation is unsupported on this platform (a Unix descriptor-relative filesystem is required), so the setup transaction cannot run safely here. No changes were made; run the same plan on a Unix host, or make the listed edits by hand.")]
    SafeMutationUnsupported,
}

pub type Result<T> = std::result::Result<T, WorkspaceError>;

#[cfg(test)]
mod tests {
    use super::*;

    /// Every user-visible variant must say what happened and name the next
    /// step. These are the whole message a `phantom workspace` failure shows.
    #[test]
    fn every_variant_names_what_happened_and_the_next_step() {
        let io_error = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let cases: Vec<(WorkspaceError, &[&str])> = vec![
            (
                WorkspaceError::RootNotDirectory(PathBuf::from("/x")),
                &["not a directory", "phantom workspace plan"],
            ),
            (
                WorkspaceError::Io {
                    path: PathBuf::from("/x/.env"),
                    source: io_error,
                },
                &["failed to inspect", "ls -ld", "retry"],
            ),
            (
                WorkspaceError::Serialization(serde_json::from_str::<u8>("\"nope\"").unwrap_err()),
                &["serialize", "re-run"],
            ),
            (
                WorkspaceError::InvalidPlan,
                &["inconsistent", "phantom workspace plan"],
            ),
            (
                WorkspaceError::PlanDrift {
                    approved_plan_id: "a".into(),
                    current_plan_id: "b".into(),
                },
                &[
                    "changed after this plan was approved",
                    "phantom workspace plan",
                ],
            ),
            (
                WorkspaceError::UnsafeTarget(PathBuf::from("/x/out")),
                &["unsafe transaction target", "phantom workspace plan"],
            ),
            (
                WorkspaceError::Participant {
                    stage: "commit",
                    code: "vault_write_failed",
                },
                &["participant failed", "restored", "phantom workspace apply"],
            ),
            (
                WorkspaceError::RollbackIncomplete,
                &["rollback", "phantom workspace apply"],
            ),
            (
                WorkspaceError::RollbackDrift(PathBuf::from("/x/.env")),
                &["changed after setup", "phantom workspace apply"],
            ),
            (
                WorkspaceError::InvalidJournal,
                &["journal", "phantom workspace plan"],
            ),
            (
                WorkspaceError::JournalMismatch,
                &["different request or plan", "phantom workspace plan"],
            ),
            (
                WorkspaceError::SafeMutationUnsupported,
                &["unsupported on this platform", "No changes were made"],
            ),
        ];
        for (error, needles) in cases {
            let message = error.to_string();
            for needle in needles {
                assert!(message.contains(needle), "{message:?} lacks {needle:?}");
            }
        }
    }
}
