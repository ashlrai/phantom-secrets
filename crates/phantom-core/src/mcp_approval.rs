//! MCP Nonce Approval — out-of-band authorization for mutating MCP tools.
//!
//! ## Problem
//!
//! MCP mutating tools (`phantom_add_secret`, `phantom_rotate`, etc.) previously
//! only checked a simple `confirm: true` boolean flag. A prompt-injected agent
//! can silently set that flag; there is no audit trail tying an approval to a
//! specific CLI invocation, and replay attacks are trivially possible.
//!
//! ## Solution — 3-tier approval flow
//!
//! 1. **Generate** — When a mutating MCP tool is called, the server generates a
//!    32-byte random nonce and a canonical arg-hash = HMAC-SHA256(sorted_json(params)).
//!    A pending approval record is written to `~/.phantom/mcp-approvals.jsonl`.
//!    The nonce is printed to stderr so the human user can see it.
//!
//! 2. **Approve** — The user runs `phantom mcp-approve <NONCE>` in an attached
//!    terminal that is outside the agent's command authority. The CLI displays a
//!    bounded, value-blind effect and parameter summary, requires a fresh typed
//!    challenge, then computes an approval token =
//!    HMAC-SHA256(nonce_hex || ":" || arg_hash_hex, approval_key). The approval
//!    event is written to the audit log. The pending record is atomically marked
//!    approved with a fresh, short use window.
//!
//! 3. **Enforce** — The MCP tool handler requires
//!    `approval_token: "<nonce_hex>:<token_hex>"` in the request. The server
//!    validates the token against the stored nonce + arg-hash before allowing the
//!    mutation. Expired and already-used nonces are both rejected
//!    (replay-resistance).
//!
//! ## Storage
//!
//! Pending approvals: `~/.phantom/mcp-approvals.jsonl` (one JSON object per line)
//! Approval key:      `~/.phantom/mcp-approval-key`   (32 random bytes, hex, mode 0600)
//!
//! The approval key is machine-local and is generated on first use.

use crate::fs::PrivateStateDir;
use hmac::{Hmac, Mac};
use lazy_static::lazy_static;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

// ── TTL ────────────────────────────────────────────────────────────────────────

/// Pending approvals expire after 5 minutes.
pub const APPROVAL_TTL_SECS: u64 = 300;

/// Approved tokens must be consumed within 5 minutes of terminal approval.
pub const APPROVED_USE_TTL_SECS: u64 = 300;

const APPROVAL_LOCK_FILE: &str = "mcp-approvals.lock";
const APPROVAL_RECORDS_FILE: &str = "mcp-approvals.jsonl";
const APPROVAL_KEY_FILE: &str = "mcp-approval-key";
const MAX_PARAMETER_SUMMARY_BYTES: usize = 4096;
const MAX_PARAMETER_STRING_BYTES: usize = 512;
const MAX_PARAMETER_COLLECTION_ITEMS: usize = 64;
const MAX_PARAMETER_DEPTH: usize = 4;
const MAX_PROJECT_ID_BYTES: usize = 1024;

lazy_static! {
    /// `flock`/Windows file locks provide the cross-process boundary. This
    /// mutex also makes ownership explicit between threads in this process,
    /// independent of platform-specific same-process file-lock semantics.
    static ref APPROVAL_PROCESS_LOCK: Mutex<()> = Mutex::new(());
}

// ── Paths ──────────────────────────────────────────────────────────────────────

fn home_dir() -> std::io::Result<PathBuf> {
    crate::home::home_dir()
}

/// Returns `~/.phantom/mcp-approvals.jsonl`.
pub fn approvals_path() -> std::io::Result<PathBuf> {
    Ok(home_dir()?.join(".phantom").join(APPROVAL_RECORDS_FILE))
}

/// Returns `~/.phantom/mcp-approval-key`.
pub fn approval_key_path() -> std::io::Result<PathBuf> {
    Ok(home_dir()?.join(".phantom").join(APPROVAL_KEY_FILE))
}

fn approval_home() -> std::io::Result<PathBuf> {
    Ok(home_dir()?.join(".phantom"))
}

/// The approval store is Phantom state under `~/.phantom`, so it shares the
/// state-directory helper: symlinked or non-directory components are refused,
/// missing `.phantom` ancestors are created 0700, and only a directory the
/// caller owns is tightened (through a no-follow handle).
///
/// A refused (symlinked or non-directory) component keeps reporting
/// `ErrorKind::InvalidData`, as this store always has.
fn ensure_private_approval_home(path: &Path) -> std::io::Result<()> {
    crate::fs::ensure_private_dir(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::Other {
            std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
        } else {
            error
        }
    })
}

fn require_regular_file_if_present(path: &Path, label: &str) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{label} is not a regular file"),
            ))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Take the approval storage lock. `~/.phantom` is created and judged by
/// [`ensure_private_approval_home`], then retained by descriptor: the lock,
/// key and records are opened, created and replaced relative to that
/// verified directory, so a directory renamed away and replaced after the
/// check cannot redirect them. A symlinked, non-regular, multiply linked or
/// foreign-owned entry is refused with `ErrorKind::InvalidData` and never
/// chmod-ed through.
fn acquire_storage_lock() -> std::io::Result<ApprovalStorageLock> {
    let process_guard = APPROVAL_PROCESS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let home = approval_home()?;
    ensure_private_approval_home(&home)?;
    let dir = PrivateStateDir::ensure(&home)?;
    let file = dir.open_file(APPROVAL_LOCK_FILE, true)?;
    fs2::FileExt::lock_exclusive(&file)?;
    Ok(ApprovalStorageLock {
        file,
        dir,
        _process_guard: process_guard,
    })
}

// ── Data types ─────────────────────────────────────────────────────────────────

/// A cryptographically random approval nonce.
///
/// The persisted, user-facing, and HMAC representation remains 64 lowercase
/// hex characters. Keeping nonce text in a validated type makes the
/// cryptographic boundary explicit: paths, effect summaries, and other record
/// strings cannot be mistaken for nonce material.
#[derive(Debug, Clone, Eq, PartialEq)]
struct ApprovalNonce {
    encoded: String,
    bytes: [u8; 32],
}

impl ApprovalNonce {
    fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self {
            encoded: hex::encode(bytes),
            bytes,
        }
    }

    fn parse(encoded: &str) -> Result<Self, &'static str> {
        if encoded.len() != 64 || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("approval nonce must be exactly 64 hexadecimal characters");
        }
        let decoded = hex::decode(encoded).map_err(|_| "approval nonce is not valid hex")?;
        let bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| "approval nonce must decode to exactly 32 bytes")?;
        Ok(Self {
            encoded: hex::encode(bytes),
            bytes,
        })
    }
}

impl Deref for ApprovalNonce {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.encoded
    }
}

impl fmt::Display for ApprovalNonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.encoded)
    }
}

impl Serialize for ApprovalNonce {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.encoded)
    }
}

impl<'de> Deserialize<'de> for ApprovalNonce {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        Self::parse(&encoded).map_err(serde::de::Error::custom)
    }
}

/// A pending (or approved) MCP approval record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    /// Hex-encoded 32-byte nonce.
    pub nonce: String,
    /// MCP tool name that requested approval.
    pub tool_name: String,
    /// Hex-encoded HMAC-SHA256 over the sorted JSON of tool params.
    pub arg_hash: String,
    /// Project identifier (current directory path).
    pub project_id: String,
    /// Value-blind description of the exact effect this tool may perform.
    #[serde(default)]
    pub effect_summary: String,
    /// Canonical JSON for the exact reviewed parameters, excluding approval
    /// transport fields. Generation rejects plaintext-bearing fields and
    /// credential-shaped values before this summary is persisted.
    #[serde(default)]
    pub parameter_summary: String,
    /// Unix timestamp when this record was created.
    pub created_at: u64,
    /// Unix timestamp when this record expires. Pending records use the
    /// creation TTL; approved records get a fresh, bounded use window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Whether the nonce has been approved by the user.
    #[serde(default)]
    pub approved: bool,
    /// Unix timestamp of approval (absent until approved).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<u64>,
}

/// On-disk representation with a typed nonce boundary. Keeping this type
/// private preserves the public `ApprovalRecord` API while ensuring serde and
/// storage flows cannot conflate ordinary record strings with nonce material.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredApprovalRecord {
    nonce: ApprovalNonce,
    tool_name: String,
    arg_hash: String,
    project_id: String,
    #[serde(default)]
    effect_summary: String,
    #[serde(default)]
    parameter_summary: String,
    created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(default)]
    approved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    approved_at: Option<u64>,
}

impl ApprovalRecord {
    /// True if the record is no longer usable. Missing expiry metadata fails
    /// closed, including legacy approved records that previously lived forever.
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(crate::time::now_unix())
    }

    fn is_expired_at(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|expires_at| now >= expires_at)
    }

    /// Seconds remaining before this record expires.
    pub fn remaining_secs(&self) -> Option<u64> {
        self.expires_at
            .map(|expires_at| expires_at.saturating_sub(crate::time::now_unix()))
    }
}

impl StoredApprovalRecord {
    fn is_expired(&self) -> bool {
        self.expires_at
            .is_none_or(|expires_at| crate::time::now_unix() >= expires_at)
    }

    fn has_informed_summary(&self) -> bool {
        !self.effect_summary.is_empty() && !self.parameter_summary.is_empty()
    }
}

impl From<StoredApprovalRecord> for ApprovalRecord {
    fn from(record: StoredApprovalRecord) -> Self {
        Self {
            nonce: record.nonce.to_string(),
            tool_name: record.tool_name,
            arg_hash: record.arg_hash,
            project_id: record.project_id,
            effect_summary: record.effect_summary,
            parameter_summary: record.parameter_summary,
            created_at: record.created_at,
            expires_at: record.expires_at,
            approved: record.approved,
            approved_at: record.approved_at,
        }
    }
}

impl TryFrom<ApprovalRecord> for StoredApprovalRecord {
    type Error = &'static str;

    fn try_from(record: ApprovalRecord) -> Result<Self, Self::Error> {
        Ok(Self {
            nonce: ApprovalNonce::parse(&record.nonce)?,
            tool_name: record.tool_name,
            arg_hash: record.arg_hash,
            project_id: record.project_id,
            effect_summary: record.effect_summary,
            parameter_summary: record.parameter_summary,
            created_at: record.created_at,
            expires_at: record.expires_at,
            approved: record.approved,
            approved_at: record.approved_at,
        })
    }
}

struct ApprovalStorageLock {
    file: File,
    /// The verified `~/.phantom`, retained for every locked file operation.
    dir: PrivateStateDir,
    _process_guard: MutexGuard<'static, ()>,
}

impl Drop for ApprovalStorageLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

// ── Approval key management ────────────────────────────────────────────────────

/// Load the approval HMAC key, generating + persisting it on first call.
pub fn load_or_create_approval_key() -> std::io::Result<Vec<u8>> {
    let lock = acquire_storage_lock()?;
    load_or_create_approval_key_locked(&lock)
}

fn load_or_create_approval_key_locked(lock: &ApprovalStorageLock) -> std::io::Result<Vec<u8>> {
    match lock.dir.open_file(APPROVAL_KEY_FILE, false) {
        Ok(file) => read_key(file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = generate_32_bytes();
            let hex_key = Zeroizing::new(hex::encode(&key));
            lock.dir
                .replace_file(APPROVAL_KEY_FILE, hex_key.as_bytes())?;
            Ok(key)
        }
        Err(error) => Err(error),
    }
}

fn read_key(mut file: File) -> std::io::Result<Vec<u8>> {
    let mut hex_str = Zeroizing::new(String::new());
    file.read_to_string(&mut hex_str)?;
    hex::decode(hex_str.trim()).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid approval key: {e}"),
        )
    })
}

// ── Canonical arg-hash ─────────────────────────────────────────────────────────

/// Compute `HMAC-SHA256(key, canonical_json(params))` where `canonical_json`
/// serialises the params `BTreeMap` (keys sorted) as compact JSON.
///
/// The key used here is the approval key so the hash is keyed — an attacker
/// who can read the approvals file but not the key cannot forge an arg-hash.
///
/// Approval transport fields are intentionally excluded. The first MCP call
/// usually has `approval_token: null`, while the approved retry has the actual
/// token; hashing that field would make a legitimate retry look tampered.
pub fn compute_arg_hash(params_json: &str, key: &[u8]) -> String {
    // Parse to a BTreeMap so keys are sorted deterministically regardless of
    // how the caller serialised the original params object.
    let mut sorted: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(params_json).unwrap_or_default();
    sorted.remove("approval_token");
    sorted.remove("approval_nonce");
    let canonical = serde_json::to_string(&sorted).unwrap_or_else(|_| params_json.to_string());
    hmac_sha256_hex(key, canonical.as_bytes())
}

fn invalid_approval_input(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message.into())
}

fn effect_summary_for_tool(tool_name: &str) -> std::io::Result<&'static str> {
    let summary = match tool_name {
        "phantom_setup_workspace" => {
            "Provision the local plan-seal key or persist a bearerless workspace apply request, as selected by phase."
        }
        "phantom_init" => "Store detected dotenv secrets in the vault and rewrite project setup files, committing the managed dotenv file last.",
        "phantom_add_secret" => "Reject the deprecated plaintext MCP add path without accepting a value.",
        "phantom_remove_secret" => "Delete the named secret and its lifecycle metadata from the local vault.",
        "phantom_rotate" => "Remap all managed local phm_ placeholders, invalidating the previous mappings.",
        "phantom_rotate_with_expiry" => "Remap managed local phm_ placeholders without changing provider credentials or lifecycle metadata.",
        "phantom_cloud_push" => "Encrypt the local vault and overwrite the authenticated Phantom Cloud copy.",
        "phantom_cloud_pull" => "Retrieve the authenticated Phantom Cloud vault and write its entries into the local vault.",
        "phantom_copy_secret" => "After target collision preflight, retrieve one local credential and transactionally create an absent target vault entry plus managed-dotenv mapping; refuse overwrite and return no value.",
        "phantom_doctor" => "Repair diagnosed project configuration or managed files when fix=true.",
        "phantom_wrap" => "Rewrite selected package.json scripts to run through phantom exec and add :raw backups.",
        "phantom_unwrap" => "Restore package.json scripts from :raw entries and remove those entries.",
        "phantom_env" => "Write the selected environment-example file.",
        "phantom_team_create" => "Send an authenticated provider request that creates a team and makes the caller its owner.",
        "phantom_team_list" => "Use the stored cloud credential to request the caller's team memberships.",
        "phantom_team_members" => "Use the stored cloud credential to request membership metadata for the selected team.",
        "phantom_team_invite" => "Send an authenticated provider request inviting the selected GitHub account to the selected team and role.",
        "phantom_team_key_publish" => "Send an authenticated provider request publishing this device's public team-vault key.",
        "phantom_team_vault_push" => "Encrypt the local vault for team members and overwrite the selected hosted team vault.",
        "phantom_team_vault_pull" => "Retrieve and decrypt the selected hosted team vault, then overwrite matching local vault entries.",
        "phantom_validate_all" => "Retrieve stored credentials, call supported provider validators, and persist value-free validation metadata.",
        "phantom_validation_schedule" => "Persist the selected background validation interval.",
        "phantom_audit_alerts" => "Backfill leak correlation, persist alert state, and dispatch configured notifications when backfill=true.",
        "phantom_audit_export_report" => "Persist the selected value-free audit report when save=true.",
        "phantom_audit_hotspot_alerts" => "Persist acknowledgements or snoozes for the selected hotspot alerts when ack=true.",
        "phantom_apply_expiry_policy" => "Persist vault-mode changes for credentials affected by the expiry policy.",
        "phantom_secrets_auto_rotate" => "Remap the selected local phm_ placeholder without rotating or syncing its provider credential.",
        "phantom_rotate_provider" => "Hard-deny automated live provider issuance before credential or network access; no provider or local state changes occur.",
        "phantom_cloud_status" => "Use the stored cloud credential to request authenticated cloud status metadata.",
        "phantom_rotate_with_candidate" | "phantom_rotate_promote" => {
            return Err(invalid_approval_input(format!(
                "{tool_name} is a deprecated hard denial and must not create an approval request"
            )));
        }
        _ => {
            return Err(invalid_approval_input(format!(
                "no reviewed MCP effect summary exists for tool '{tool_name}'"
            )));
        }
    };
    Ok(summary)
}

fn forbidden_plaintext_field(field: &str) -> bool {
    let field = field.to_ascii_lowercase();
    const EXACT: &[&str] = &[
        "value",
        "secret",
        "secret_value",
        "plaintext",
        "credential",
        "credentials",
        "password",
        "passphrase",
        "api_key",
        "access_token",
        "refresh_token",
        "auth_token",
        "authorization",
        "private_key",
        "client_secret",
        "token",
    ];
    const SUFFIXES: &[&str] = &[
        "_value",
        "_password",
        "_passphrase",
        "_credential",
        "_credentials",
        "_access_token",
        "_refresh_token",
        "_auth_token",
        "_private_key",
        "_client_secret",
    ];
    EXACT.contains(&field.as_str()) || SUFFIXES.iter().any(|suffix| field.ends_with(suffix))
}

fn credential_shaped_string(value: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_",
        "pk_",
        "rk_",
        "whsec_",
        "Bearer ",
        "ghp_",
        "gho_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "shpat_",
        "-----BEGIN ",
    ];
    PREFIXES.iter().any(|prefix| value.starts_with(prefix))
        || (value.contains("://") && value.contains('@'))
        || (value.contains("://")
            && value.split_once('?').is_some_and(|(_, query)| {
                query.split('&').any(|pair| {
                    pair.split_once('=').is_some_and(|(name, _)| {
                        matches!(
                            name.to_ascii_lowercase().as_str(),
                            "api_key"
                                | "apikey"
                                | "api-key"
                                | "access_token"
                                | "auth_token"
                                | "token"
                                | "password"
                                | "secret"
                                | "sig"
                                | "signature"
                        )
                    })
                })
            }))
}

fn validate_summary_value(
    value: &serde_json::Value,
    path: &str,
    depth: usize,
) -> std::io::Result<()> {
    if depth > MAX_PARAMETER_DEPTH {
        return Err(invalid_approval_input(format!(
            "MCP approval parameters exceed maximum nesting at {path}"
        )));
    }
    match value {
        serde_json::Value::String(string) => {
            if string.len() > MAX_PARAMETER_STRING_BYTES {
                return Err(invalid_approval_input(format!(
                    "MCP approval parameter {path} exceeds {MAX_PARAMETER_STRING_BYTES} bytes"
                )));
            }
            if credential_shaped_string(string) {
                return Err(invalid_approval_input(format!(
                    "MCP approval parameter {path} looks like credential plaintext; values are forbidden on the approval wire"
                )));
            }
        }
        serde_json::Value::Array(items) => {
            if items.len() > MAX_PARAMETER_COLLECTION_ITEMS {
                return Err(invalid_approval_input(format!(
                    "MCP approval parameter {path} has too many items"
                )));
            }
            for (index, item) in items.iter().enumerate() {
                validate_summary_value(item, &format!("{path}[{index}]"), depth + 1)?;
            }
        }
        serde_json::Value::Object(fields) => {
            if fields.len() > MAX_PARAMETER_COLLECTION_ITEMS {
                return Err(invalid_approval_input(format!(
                    "MCP approval parameter {path} has too many fields"
                )));
            }
            for (field, nested) in fields {
                if forbidden_plaintext_field(field) {
                    return Err(invalid_approval_input(format!(
                        "MCP approval parameters contain forbidden plaintext-bearing field '{field}'"
                    )));
                }
                validate_summary_value(nested, &format!("{path}.{field}"), depth + 1)?;
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
    Ok(())
}

fn build_parameter_summary(params_json: &str) -> std::io::Result<String> {
    let mut params: serde_json::Value = serde_json::from_str(params_json).map_err(|error| {
        invalid_approval_input(format!(
            "MCP approval parameters are not valid JSON: {error}"
        ))
    })?;
    let fields = params
        .as_object_mut()
        .ok_or_else(|| invalid_approval_input("MCP approval parameters must be a JSON object"))?;
    fields.remove("approval_token");
    fields.remove("approval_nonce");
    validate_summary_value(&params, "$", 0)?;
    let summary = serde_json::to_string(&params).map_err(|error| {
        invalid_approval_input(format!("MCP approval parameter summary failed: {error}"))
    })?;
    if summary.len() > MAX_PARAMETER_SUMMARY_BYTES {
        return Err(invalid_approval_input(format!(
            "MCP approval parameter summary exceeds {MAX_PARAMETER_SUMMARY_BYTES} bytes"
        )));
    }
    Ok(summary)
}

// ── Nonce generation ───────────────────────────────────────────────────────────

/// Generate a pending approval record, persist it, and return the nonce hex
/// string.  The caller (MCP server) should print the nonce to stderr.
///
/// `params_json` is the raw JSON of the tool's parameters (used for arg-hash).
pub fn generate_pending_approval(
    tool_name: &str,
    params_json: &str,
    project_id: &str,
) -> std::io::Result<String> {
    if tool_name.len() > 128
        || !tool_name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(invalid_approval_input("invalid MCP approval tool name"));
    }
    if project_id.is_empty() || project_id.len() > MAX_PROJECT_ID_BYTES {
        return Err(invalid_approval_input(
            "invalid MCP approval project identifier",
        ));
    }
    if credential_shaped_string(project_id) {
        return Err(invalid_approval_input(
            "MCP approval project identifier looks like credential plaintext",
        ));
    }
    let effect_summary = effect_summary_for_tool(tool_name)?.to_string();
    let parameter_summary = build_parameter_summary(params_json)?;
    let lock = acquire_storage_lock()?;
    let key = load_or_create_approval_key_locked(&lock)?;
    let mut records = load_records(&lock.dir)?.unwrap_or_default();
    records.retain(|record| !record.is_expired());

    let nonce = loop {
        let candidate = ApprovalNonce::generate();
        if records.iter().all(|record| record.nonce != candidate) {
            break candidate;
        }
    };
    let arg_hash = compute_arg_hash(params_json, &key);
    let now = crate::time::now_unix();

    let record = StoredApprovalRecord {
        nonce: nonce.clone(),
        tool_name: tool_name.to_string(),
        arg_hash,
        project_id: project_id.to_string(),
        effect_summary,
        parameter_summary,
        created_at: now,
        expires_at: Some(now + APPROVAL_TTL_SECS),
        approved: false,
        approved_at: None,
    };

    records.push(record);
    write_records(&lock.dir, &records)?;
    Ok(nonce.to_string())
}

// ── Approval token computation ─────────────────────────────────────────────────

/// Compute the approval token: `HMAC-SHA256(key, nonce_hex || ":" || arg_hash_hex)`.
///
/// This ties the token to both the specific nonce and the exact params that were
/// approved, preventing token reuse across different operations.
pub fn compute_approval_token(nonce: &str, arg_hash: &str, key: &[u8]) -> String {
    let message = format!("{nonce}:{arg_hash}");
    hmac_sha256_hex(key, message.as_bytes())
}

fn compute_typed_approval_token(nonce: &ApprovalNonce, arg_hash: &str, key: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    let nonce_hex = hex::encode(nonce.bytes);
    mac.update(nonce_hex.as_bytes());
    mac.update(b":");
    mac.update(arg_hash.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

// ── CLI: approve a nonce ───────────────────────────────────────────────────────

/// Outcome returned by [`approve_nonce`].
#[derive(Debug)]
pub struct ApprovalOutcome {
    /// The computed approval token to present back to the MCP tool.
    pub approval_token: String,
    /// Tool name that was approved.
    pub tool_name: String,
    /// Arg-hash that was approved.
    pub arg_hash: String,
}

/// Called by `phantom mcp-approve <NONCE>`.
///
/// Verifies the nonce exists, has not expired, marks it approved, logs the
/// event, and returns the approval token.
pub fn approve_nonce(nonce_hex: &str) -> std::io::Result<ApprovalOutcome> {
    let nonce = ApprovalNonce::parse(nonce_hex).map_err(invalid_approval_input)?;
    let lock = acquire_storage_lock()?;
    let key = load_or_create_approval_key_locked(&lock)?;

    // Load all records, find and validate target.
    let Some(mut records) = load_records(&lock.dir)? else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "No pending approvals found. Generate one by calling the MCP tool first.".to_string(),
        ));
    };
    let idx = records.iter().position(|record| record.nonce == nonce);

    let idx = idx.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Nonce '{nonce_hex}' not found. It may have expired or already been used."),
        )
    })?;

    {
        let rec = &records[idx];
        if rec.is_expired() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "Nonce '{nonce_hex}' has expired (TTL {}s). \
                     Call the MCP tool again to generate a fresh nonce.",
                    APPROVAL_TTL_SECS
                ),
            ));
        }
        if rec.approved {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("Nonce '{nonce_hex}' has already been approved."),
            ));
        }
        if !rec.has_informed_summary() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Pending approval predates the informed-consent record format; generate a fresh request.",
            ));
        }
    }

    // Mark approved.
    let now = crate::time::now_unix();
    records[idx].approved = true;
    records[idx].approved_at = Some(now);
    records[idx].expires_at = Some(now.saturating_add(APPROVED_USE_TTL_SECS));

    let tool_name = records[idx].tool_name.clone();
    let arg_hash = records[idx].arg_hash.clone();

    // Rewrite the file atomically.
    write_records(&lock.dir, &records)?;

    // Log to audit trail.
    crate::audit::log(
        "mcp.approval.granted",
        Some(&format!("{tool_name}:{nonce_hex}")),
    );

    let approval_token = compute_typed_approval_token(&nonce, &arg_hash, &key);

    Ok(ApprovalOutcome {
        approval_token,
        tool_name,
        arg_hash,
    })
}

/// Inspect one pending approval without mutating it. The terminal ceremony must
/// call this before requesting confirmation, then call [`approve_nonce`] only
/// after the operator types the fresh challenge.
pub fn inspect_pending_approval(nonce_hex: &str) -> std::io::Result<ApprovalRecord> {
    let nonce = ApprovalNonce::parse(nonce_hex).map_err(invalid_approval_input)?;
    let lock = acquire_storage_lock()?;
    let Some(records) = load_records(&lock.dir)? else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "No pending approvals found. Generate one by calling the MCP tool first.",
        ));
    };
    let record = records
        .into_iter()
        .find(|record| record.nonce == nonce)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Nonce '{nonce_hex}' not found. It may have expired or already been used."),
            )
        })?;
    if record.is_expired() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("Nonce '{nonce_hex}' has expired. Generate a fresh request."),
        ));
    }
    if record.approved {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("Nonce '{nonce_hex}' has already been approved."),
        ));
    }
    if !record.has_informed_summary() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Pending approval predates the informed-consent record format; generate a fresh request.",
        ));
    }
    Ok(record.into())
}

// ── MCP server: validate approval token ───────────────────────────────────────

/// Validate an approval token presented in an MCP tool call.
///
/// Returns `Ok(())` if valid, `Err(message)` otherwise.
///
/// The function:
/// 1. Loads the nonce record from storage.
/// 2. Checks the record is marked approved and not expired.
/// 3. Re-computes the expected arg-hash from the current `params_json`.
/// 4. Re-computes the expected approval token.
/// 5. Constant-time-compares with the presented token.
///
/// On success the nonce is consumed (deleted) to prevent replay.
pub fn validate_and_consume_approval(
    nonce_hex: &str,
    approval_token: &str,
    tool_name: &str,
    params_json: &str,
    project_id: &str,
) -> Result<(), String> {
    let nonce = ApprovalNonce::parse(nonce_hex).map_err(str::to_string)?;
    let lock =
        acquire_storage_lock().map_err(|e| format!("Failed to lock approval storage: {e}"))?;
    let key = load_or_create_approval_key_locked(&lock)
        .map_err(|e| format!("Failed to load approval key: {e}"))?;

    let Some(mut records) =
        load_records(&lock.dir).map_err(|e| format!("Failed to load approvals: {e}"))?
    else {
        return Err(
            "No pending approvals found. Run `phantom mcp-approve <NONCE>` first.".to_string(),
        );
    };

    let idx = records
        .iter()
        .position(|record| record.nonce == nonce)
        .ok_or_else(|| {
            format!(
                "Nonce '{nonce_hex}' not found. It may have expired or been consumed. \
                 Call the tool again to generate a fresh nonce."
            )
        })?;

    {
        let rec = &records[idx];

        if rec.tool_name != tool_name {
            return Err(format!(
                "Approval nonce was issued for tool '{}', not '{tool_name}'.",
                rec.tool_name
            ));
        }

        if rec.project_id != project_id {
            return Err(format!(
                "Approval nonce was issued for project '{}', not '{project_id}'.",
                rec.project_id
            ));
        }

        if !rec.approved {
            return Err(format!(
                "Nonce '{nonce_hex}' has not been approved yet. \
                 Run `phantom mcp-approve {nonce_hex}` in a trusted terminal."
            ));
        }

        if !rec.has_informed_summary() {
            return Err(
                "Approval record predates the informed-consent format. Generate and review a fresh request."
                    .to_string(),
            );
        }

        if rec.is_expired() {
            return Err(format!(
                "Approval token for nonce '{nonce_hex}' has expired. Call the tool again to generate a fresh nonce."
            ));
        }

        // Re-compute arg-hash from current params to detect param-substitution.
        let expected_arg_hash = compute_arg_hash(params_json, &key);
        if expected_arg_hash != rec.arg_hash {
            crate::audit::log(
                "mcp.approval.param_mismatch",
                Some(&format!("{tool_name}:{nonce_hex}")),
            );
            return Err(format!(
                "Approval token parameter mismatch for tool '{tool_name}'. \
                 The tool parameters have changed since the nonce was approved. \
                 This may indicate a replay or substitution attack."
            ));
        }

        // Verify the approval token.
        let expected_token = compute_typed_approval_token(&nonce, &rec.arg_hash, &key);
        if !constant_time_eq(approval_token.as_bytes(), expected_token.as_bytes()) {
            crate::audit::log(
                "mcp.approval.invalid_token",
                Some(&format!("{tool_name}:{nonce_hex}")),
            );
            return Err(format!(
                "Invalid approval token for nonce '{nonce_hex}'. \
                 Possible replay attack or tampered token."
            ));
        }
    }

    // Consume the nonce (remove from storage) to prevent replay.
    records.remove(idx);
    write_records(&lock.dir, &records).map_err(|e| format!("Failed to consume nonce: {e}"))?;

    crate::audit::log(
        "mcp.approval.consumed",
        Some(&format!("{tool_name}:{nonce_hex}")),
    );

    Ok(())
}

// ── Storage helpers ────────────────────────────────────────────────────────────

#[cfg(test)]
fn append_record(record: &ApprovalRecord) -> std::io::Result<()> {
    let lock = acquire_storage_lock()?;
    let mut records = load_records(&lock.dir)?.unwrap_or_default();
    let stored = StoredApprovalRecord::try_from(record.clone()).map_err(invalid_approval_input)?;
    records.push(stored);
    write_records(&lock.dir, &records)
}

/// Read the records relative to the retained storage directory; `None` when
/// the records file does not exist yet.
fn load_records(dir: &PrivateStateDir) -> std::io::Result<Option<Vec<StoredApprovalRecord>>> {
    match dir.open_file(APPROVAL_RECORDS_FILE, false) {
        Ok(file) => parse_records(BufReader::new(file)).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Test access to the records file at `path` (`~/.phantom/...`), through the
/// same retained-directory helpers the locked writers use.
#[cfg(test)]
fn load_all_records(path: &Path) -> std::io::Result<Vec<StoredApprovalRecord>> {
    let dir = PrivateStateDir::ensure(path.parent().expect("records file has a parent"))?;
    load_records(&dir)?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no approval records"))
}

#[cfg(test)]
fn rewrite_records(path: &Path, records: &[StoredApprovalRecord]) -> std::io::Result<()> {
    let dir = PrivateStateDir::ensure(path.parent().expect("records file has a parent"))?;
    write_records(&dir, records)
}

fn parse_records(reader: impl BufRead) -> std::io::Result<Vec<StoredApprovalRecord>> {
    let mut records = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let record = serde_json::from_str::<StoredApprovalRecord>(trimmed).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid MCP approval record on line {}: {error}", index + 1),
            )
        })?;
        records.push(record);
    }
    Ok(records)
}

/// Atomically replace the records file relative to the retained directory.
/// An existing entry must be an owned, single-link regular file.
fn write_records(dir: &PrivateStateDir, records: &[StoredApprovalRecord]) -> std::io::Result<()> {
    match dir.open_file(APPROVAL_RECORDS_FILE, false) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut contents = Vec::new();
    for record in records {
        serde_json::to_writer(&mut contents, record)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        contents.push(b'\n');
    }
    dir.replace_file(APPROVAL_RECORDS_FILE, &contents)
}

// ── Crypto helpers ─────────────────────────────────────────────────────────────

fn generate_32_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time byte slice comparison to prevent timing attacks.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ── Public query helpers ───────────────────────────────────────────────────────

/// Return all non-expired pending approval records (for status display).
pub fn list_pending_approvals() -> std::io::Result<Vec<ApprovalRecord>> {
    let lock = acquire_storage_lock()?;
    let Some(records) = load_records(&lock.dir)? else {
        return Ok(vec![]);
    };
    Ok(records
        .into_iter()
        .filter(|r| !r.approved && !r.is_expired())
        .map(ApprovalRecord::from)
        .collect())
}

/// Value-free view of one approval record: no nonce, argument hash, or
/// parameter summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalStatusEntry {
    pub tool_name: String,
    pub project_id: String,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub approved: bool,
    pub approved_at: Option<u64>,
    pub expired: bool,
}

/// Read-only snapshot for status displays. Unlike [`list_pending_approvals`]
/// this takes no storage lock and creates no directory or lock file, so it
/// writes nothing even on a machine that has never used MCP approvals. Writers
/// replace the file atomically, so an unlocked read sees a whole file.
///
/// The storage directory and records file are held to the same shape the
/// locked writers enforce (a real directory, a regular file opened without
/// following a symlink), so status never reports records the MCP server
/// would refuse to use.
pub fn read_approval_status() -> std::io::Result<Vec<ApprovalStatusEntry>> {
    if !approval_home_is_real_dir_if_present()? {
        return Ok(Vec::new());
    }
    let path = approvals_path()?;
    let records = match crate::fs::read_regular_file(&path) {
        Ok(Some(bytes)) => parse_records(&bytes[..])?,
        Ok(None) => Vec::new(),
        Err(error) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("MCP approval records: {error}"),
            ))
        }
    };
    Ok(records
        .into_iter()
        .map(|r| ApprovalStatusEntry {
            expired: r.is_expired(),
            tool_name: r.tool_name,
            project_id: r.project_id,
            created_at: r.created_at,
            expires_at: r.expires_at,
            approved: r.approved,
            approved_at: r.approved_at,
        })
        .collect())
}

/// Whether the approval HMAC key file exists. The key is never read.
/// A symlink or other non-regular entry is an error, not "absent": the MCP
/// server refuses such a key, so reporting it as not created would mislead.
pub fn approval_key_present() -> std::io::Result<bool> {
    if !approval_home_is_real_dir_if_present()? {
        return Ok(false);
    }
    let path = approval_key_path()?;
    require_regular_file_if_present(&path, "MCP approval key")?;
    Ok(std::fs::symlink_metadata(&path).is_ok())
}

/// `Ok(false)` when `~/.phantom` is absent; an error when it exists but is a
/// symlink or not a directory (the locked writers refuse that layout).
fn approval_home_is_real_dir_if_present() -> std::io::Result<bool> {
    match std::fs::symlink_metadata(approval_home()?) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "MCP approval storage directory is not a real directory",
            ))
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Prune expired and consumed records from the approvals file.
pub fn prune_stale_approvals() -> std::io::Result<usize> {
    let lock = acquire_storage_lock()?;
    let Some(records) = load_records(&lock.dir)? else {
        return Ok(0);
    };
    let kept: Vec<StoredApprovalRecord> = records
        .iter()
        .filter(|r| !r.is_expired())
        .cloned()
        .collect();
    let pruned = records.len() - kept.len();
    if pruned > 0 {
        write_records(&lock.dir, &kept)?;
    }
    Ok(pruned)
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// The approval home directory goes through the shared state-dir helper: a
    /// symlinked `.phantom` ancestor is refused instead of followed, so
    /// nothing is created at the link's target.
    #[cfg(unix)]
    #[test]
    fn approval_home_dir_refuses_a_symlinked_phantom_ancestor() {
        let base = TempDir::new().unwrap();
        let elsewhere = base.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::create_dir(base.path().join("home")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, base.path().join("home/.phantom")).unwrap();

        let target = base.path().join("home/.phantom/nested");
        assert!(ensure_private_approval_home(&target).is_err());
        assert!(!elsewhere.join("nested").exists());
    }

    /// A symlink standing in for the approval home directory is refused and the
    /// directory it points at keeps its mode.
    #[cfg(unix)]
    #[test]
    fn approval_home_dir_refuses_a_symlinked_dir_and_leaves_its_target_alone() {
        use std::os::unix::fs::PermissionsExt;
        let base = TempDir::new().unwrap();
        let elsewhere = base.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = base.path().join(".phantom");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();

        assert!(ensure_private_approval_home(&link).is_err());
        let mode = std::fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    /// Missing `.phantom` ancestors are created private, and an existing
    /// group-readable directory the caller owns is tightened to 0700.
    #[cfg(unix)]
    #[test]
    fn approval_home_dir_creates_private_ancestors_and_tightens_owned_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let base = TempDir::new().unwrap();
        let state = base.path().join("home/.phantom");
        let nested = state.join("nested");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        ensure_private_approval_home(&nested).unwrap();
        assert_eq!(mode(&state), 0o700);
        assert_eq!(mode(&nested), 0o700);

        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o750)).unwrap();
        ensure_private_approval_home(&nested).unwrap();
        assert_eq!(mode(&nested), 0o700);
    }

    /// A directory owned by another user is never chmod-ed. Only root can
    /// hand a directory to another uid, so the check runs only there.
    #[cfg(unix)]
    #[test]
    fn approval_home_dir_leaves_a_foreign_owned_dir_untouched() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let base = TempDir::new().unwrap();
        let state = base.path().join(".phantom");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::chown(&state, Some(65534), Some(65534)).unwrap();

        ensure_private_approval_home(&state).unwrap();
        let mode = std::fs::metadata(&state).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    fn with_temp_home<F: FnOnce()>(f: F) {
        // Each test gets its own HOME so approval files don't bleed.
        // Use the shared ENV_LOCK from test_support so HOME mutations
        // in mcp_approval tests don't race with audit tests.
        let dir = TempDir::new().unwrap();
        let _guard = crate::test_support::ENV_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let prev = std::env::var("HOME").ok();
        std::env::set_var("HOME", dir.path());
        f();
        match prev {
            Some(p) => std::env::set_var("HOME", p),
            None => std::env::remove_var("HOME"),
        }
    }

    fn test_nonce() -> ApprovalNonce {
        ApprovalNonce::generate()
    }

    #[test]
    fn test_nonce_generation() {
        with_temp_home(|| {
            let nonce = generate_pending_approval(
                "phantom_add_secret",
                r#"{"name":"API_KEY","confirm":true}"#,
                "proj-1",
            )
            .unwrap();
            assert_eq!(nonce.len(), 64, "nonce should be 32 bytes = 64 hex chars");
            // Should be parseable as hex.
            hex::decode(&nonce).unwrap();

            let record = inspect_pending_approval(&nonce).unwrap();
            assert_eq!(record.tool_name, "phantom_add_secret");
            assert_eq!(record.project_id, "proj-1");
            assert_eq!(
                record.parameter_summary,
                r#"{"confirm":true,"name":"API_KEY"}"#
            );
            assert!(record.effect_summary.contains("deprecated plaintext MCP"));
        });
    }

    fn assert_rejected_before_persistence(tool: &str, params: &str, project: &str, needle: &str) {
        let error = generate_pending_approval(tool, params, project).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
        assert!(error.to_string().contains(needle), "{needle}: {error}");
        assert!(!approvals_path().unwrap().exists(), "{needle}");
    }

    #[test]
    fn malformed_tool_and_project_identifiers_are_rejected_before_persistence() {
        with_temp_home(|| {
            let params = r#"{"name":"API_KEY","confirm":true}"#;
            for tool in ["Phantom_Add_Secret", "phantom-add-secret", "phantom add"] {
                assert_rejected_before_persistence(
                    tool,
                    params,
                    "proj-1",
                    "invalid MCP approval tool name",
                );
            }
            assert_rejected_before_persistence(
                "phantom_add_secret",
                params,
                "",
                "invalid MCP approval project identifier",
            );
            let credential_project = format!("sk-{}", "a".repeat(24));
            assert_rejected_before_persistence(
                "phantom_add_secret",
                params,
                &credential_project,
                "project identifier looks like credential plaintext",
            );
            for deprecated in ["phantom_rotate_with_candidate", "phantom_rotate_promote"] {
                assert_rejected_before_persistence(
                    deprecated,
                    params,
                    "proj-1",
                    "deprecated hard denial",
                );
            }
        });
    }

    #[test]
    fn oversized_or_deep_parameters_are_rejected_before_persistence() {
        with_temp_home(|| {
            let tool = "phantom_add_secret";
            let deep = serde_json::json!({"a": {"a": {"a": {"a": {"a": {"a": 1}}}}}});
            assert_rejected_before_persistence(
                tool,
                &deep.to_string(),
                "proj-1",
                "maximum nesting",
            );

            let long = serde_json::json!({"name": "x".repeat(MAX_PARAMETER_STRING_BYTES + 1)});
            assert_rejected_before_persistence(tool, &long.to_string(), "proj-1", "exceeds");

            let items = serde_json::json!({"names": vec![0; MAX_PARAMETER_COLLECTION_ITEMS + 1]});
            assert_rejected_before_persistence(
                tool,
                &items.to_string(),
                "proj-1",
                "too many items",
            );

            let fields = (0..=MAX_PARAMETER_COLLECTION_ITEMS)
                .map(|i| (format!("f{i}"), serde_json::json!(0)))
                .collect::<serde_json::Map<_, _>>();
            assert_rejected_before_persistence(
                tool,
                &serde_json::Value::Object(fields).to_string(),
                "proj-1",
                "too many fields",
            );

            // Every value within limits, but the whole summary is too large.
            let wide = (0..20)
                .map(|i| (format!("f{i}"), serde_json::json!("y".repeat(300))))
                .collect::<serde_json::Map<_, _>>();
            let wide = serde_json::Value::Object(wide).to_string();
            assert!(wide.len() > MAX_PARAMETER_SUMMARY_BYTES);
            assert_rejected_before_persistence(tool, &wide, "proj-1", "summary");
        });
    }

    #[test]
    fn inspect_refuses_expired_or_already_approved_nonces() {
        with_temp_home(|| {
            let params = r#"{"name":"API_KEY","confirm":true}"#;
            let approved =
                generate_pending_approval("phantom_add_secret", params, "proj-1").unwrap();
            approve_nonce(&approved).unwrap();
            let error = inspect_pending_approval(&approved).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists, "{error}");

            let expired =
                generate_pending_approval("phantom_add_secret", params, "proj-1").unwrap();
            let path = approvals_path().unwrap();
            let mut records = load_all_records(&path).unwrap();
            for record in records.iter_mut() {
                if record.nonce.to_string() == expired {
                    record.expires_at = Some(crate::time::now_unix().saturating_sub(1));
                }
            }
            rewrite_records(&path, &records).unwrap();
            let error = inspect_pending_approval(&expired).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
        });
    }

    const STORAGE_PARAMS: &str = r#"{"name":"API_KEY","confirm":true}"#;

    #[test]
    fn pending_list_excludes_approved_records() {
        with_temp_home(|| {
            let approved =
                generate_pending_approval("phantom_add_secret", STORAGE_PARAMS, "proj-1").unwrap();
            approve_nonce(&approved).unwrap();
            assert!(list_pending_approvals().unwrap().is_empty());
            generate_pending_approval("phantom_remove_secret", STORAGE_PARAMS, "proj-1").unwrap();
            let pending = list_pending_approvals().unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].tool_name, "phantom_remove_secret");
        });
    }

    /// Once the lock is held, the key and records resolve through the
    /// retained `~/.phantom`, so renaming it away and putting another
    /// directory at the path redirects nothing.
    #[cfg(unix)]
    #[test]
    fn locked_operations_resolve_through_the_retained_directory() {
        with_temp_home(|| {
            let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap()).join(".phantom");
            let lock = acquire_storage_lock().unwrap();
            let moved = home.with_file_name("moved-phantom");
            std::fs::rename(&home, &moved).unwrap();
            std::fs::create_dir(&home).unwrap();

            load_or_create_approval_key_locked(&lock).unwrap();
            write_records(&lock.dir, &[]).unwrap();

            assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
            assert!(moved.join(APPROVAL_KEY_FILE).is_file());
            assert!(moved.join(APPROVAL_RECORDS_FILE).is_file());
        });
    }

    /// A lock or key file hard-linked to an outside file is refused, and the
    /// shared inode's mode is never changed through the link.
    #[cfg(unix)]
    #[test]
    fn hard_linked_lock_or_key_is_refused_without_chmod() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        for entry in [APPROVAL_LOCK_FILE, "mcp-approval-key"] {
            with_temp_home(|| {
                let home =
                    std::path::PathBuf::from(std::env::var_os("HOME").unwrap()).join(".phantom");
                std::fs::create_dir(&home).unwrap();
                let outside = TempDir::new().unwrap();
                let shared = outside.path().join("shared");
                let contents = if entry == APPROVAL_LOCK_FILE {
                    Vec::new()
                } else {
                    hex::encode(generate_32_bytes()).into_bytes()
                };
                std::fs::write(&shared, &contents).unwrap();
                std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o644)).unwrap();
                std::fs::hard_link(&shared, home.join(entry)).unwrap();

                let error = load_or_create_approval_key().unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
                assert_eq!(mode(&shared), 0o644, "{entry}");
                assert_eq!(std::fs::read(&shared).unwrap(), contents);
            });
        }
    }

    #[cfg(unix)]
    #[test]
    fn approval_storage_refuses_symlinks_and_tightens_permissions() {
        use std::os::unix::fs::PermissionsExt;
        with_temp_home(|| {
            let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap()).join(".phantom");
            let outside = TempDir::new().unwrap();

            // Symlinked storage directory.
            std::os::unix::fs::symlink(outside.path(), &home).unwrap();
            let error = generate_pending_approval("phantom_add_secret", STORAGE_PARAMS, "proj-1")
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
            assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
            std::fs::remove_file(&home).unwrap();

            // Loose modes on a pre-existing directory and lock file are tightened.
            std::fs::create_dir(&home).unwrap();
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
            let lock = home.join("mcp-approvals.lock");
            std::fs::write(&lock, b"").unwrap();
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
            generate_pending_approval("phantom_add_secret", STORAGE_PARAMS, "proj-1").unwrap();
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&home), 0o700);
            assert_eq!(mode(&lock), 0o600);

            // Symlinked records file pointing outside (empty, so it parses).
            let records = home.join("mcp-approvals.jsonl");
            let victim = outside.path().join("victim");
            std::fs::write(&victim, b"").unwrap();
            std::fs::remove_file(&records).unwrap();
            std::os::unix::fs::symlink(&victim, &records).unwrap();
            let error = generate_pending_approval("phantom_add_secret", STORAGE_PARAMS, "proj-1")
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
            assert!(std::fs::symlink_metadata(&records)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_eq!(std::fs::read(&victim).unwrap(), b"");
            std::fs::remove_file(&records).unwrap();

            // Symlinked lock file pointing outside.
            let lock_victim = outside.path().join("lock-victim");
            std::fs::write(&lock_victim, b"").unwrap();
            std::fs::set_permissions(&lock_victim, std::fs::Permissions::from_mode(0o644)).unwrap();
            std::fs::remove_file(&lock).unwrap();
            std::os::unix::fs::symlink(&lock_victim, &lock).unwrap();
            assert!(
                generate_pending_approval("phantom_add_secret", STORAGE_PARAMS, "proj-1").is_err()
            );
            assert_eq!(mode(&lock_victim), 0o644);
        });
    }

    #[test]
    fn empty_or_truncated_approval_tokens_are_rejected() {
        with_temp_home(|| {
            let nonce =
                generate_pending_approval("phantom_add_secret", STORAGE_PARAMS, "proj-1").unwrap();
            let token = approve_nonce(&nonce).unwrap().approval_token;
            for presented in [
                &token[..0],
                &token[..token.len() / 2],
                &token[..token.len() - 1],
            ] {
                assert!(
                    validate_and_consume_approval(
                        &nonce,
                        presented,
                        "phantom_add_secret",
                        STORAGE_PARAMS,
                        "proj-1",
                    )
                    .is_err(),
                    "accepted a {}-byte token",
                    presented.len()
                );
            }
            validate_and_consume_approval(
                &nonce,
                &token,
                "phantom_add_secret",
                STORAGE_PARAMS,
                "proj-1",
            )
            .unwrap();
        });
    }

    #[test]
    fn plaintext_bearing_fields_are_rejected_before_persistence() {
        with_temp_home(|| {
            let error = generate_pending_approval(
                "phantom_add_secret",
                r#"{"name":"API_KEY","secret_value":"do-not-store","confirm":true}"#,
                "proj-1",
            )
            .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(error
                .to_string()
                .contains("forbidden plaintext-bearing field"));
            assert!(!approvals_path().unwrap().exists());
        });
    }

    #[test]
    fn credential_shaped_strings_and_unreviewed_tools_are_rejected() {
        with_temp_home(|| {
            let credential_error = generate_pending_approval(
                "phantom_remove_secret",
                r#"{"name":"sk-not-a-name","confirm":true}"#,
                "proj-1",
            )
            .unwrap_err();
            assert!(credential_error
                .to_string()
                .contains("credential plaintext"));

            let tool_error = generate_pending_approval(
                "phantom_unreviewed_effect",
                r#"{"confirm":true}"#,
                "proj-1",
            )
            .unwrap_err();
            assert!(tool_error
                .to_string()
                .contains("no reviewed MCP effect summary"));
            assert!(!approvals_path().unwrap().exists());
        });
    }

    #[test]
    fn legacy_pending_record_cannot_be_approved_without_informed_summary() {
        with_temp_home(|| {
            let nonce = test_nonce();
            let record = ApprovalRecord {
                nonce: nonce.to_string(),
                tool_name: "phantom_rotate".to_string(),
                arg_hash: "deadbeef".to_string(),
                project_id: "proj".to_string(),
                effect_summary: String::new(),
                parameter_summary: String::new(),
                created_at: crate::time::now_unix(),
                expires_at: Some(crate::time::now_unix() + APPROVAL_TTL_SECS),
                approved: false,
                approved_at: None,
            };
            append_record(&record).unwrap();

            let inspect_error = inspect_pending_approval(&nonce).unwrap_err();
            assert_eq!(inspect_error.kind(), std::io::ErrorKind::InvalidData);
            let approve_error = approve_nonce(&nonce).unwrap_err();
            assert_eq!(approve_error.kind(), std::io::ErrorKind::InvalidData);
            assert!(!load_all_records(&approvals_path().unwrap()).unwrap()[0].approved);
        });
    }

    #[test]
    fn test_approval_roundtrip() {
        with_temp_home(|| {
            let nonce =
                generate_pending_approval("phantom_rotate", r#"{"confirm":true}"#, "proj-rotate")
                    .unwrap();

            // Approve it.
            let outcome = approve_nonce(&nonce).unwrap();
            assert_eq!(outcome.tool_name, "phantom_rotate");
            assert!(!outcome.approval_token.is_empty());

            // Validate and consume.
            validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_rotate",
                r#"{"confirm":true}"#,
                "proj-rotate",
            )
            .unwrap();
        });
    }

    #[test]
    fn approved_token_gets_fresh_bounded_use_window_and_expires() {
        with_temp_home(|| {
            let params = r#"{"confirm":true}"#;
            let nonce = generate_pending_approval("phantom_rotate", params, "proj-expiry").unwrap();
            let outcome = approve_nonce(&nonce).unwrap();
            let path = approvals_path().unwrap();
            let mut records = load_all_records(&path).unwrap();
            let record = records
                .iter_mut()
                .find(|record| record.nonce.encoded == nonce)
                .expect("approved record exists");
            let approved_at = record.approved_at.expect("approval timestamp");
            assert_eq!(
                record.expires_at,
                Some(approved_at.saturating_add(APPROVED_USE_TTL_SECS))
            );

            record.expires_at = Some(1);
            rewrite_records(&path, &records).unwrap();
            let error = validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_rotate",
                params,
                "proj-expiry",
            )
            .unwrap_err();
            assert!(error.contains("expired"), "unexpected error: {error}");
        });
    }

    #[test]
    fn test_ttl_expiration() {
        // Build a record that expired 1 second ago.
        let expired = ApprovalRecord {
            nonce: test_nonce().to_string(),
            tool_name: "test_tool".to_string(),
            arg_hash: "aabbcc".to_string(),
            project_id: "test-project".to_string(),
            effect_summary: "Test effect.".to_string(),
            parameter_summary: "{}".to_string(),
            created_at: 0,
            expires_at: Some(1), // UNIX epoch + 1 second — long expired
            approved: false,
            approved_at: None,
        };
        assert!(expired.is_expired());

        // A non-expired unapproved record.
        let future_exp = crate::time::now_unix() + 9999;
        let fresh = ApprovalRecord {
            expires_at: Some(future_exp),
            ..expired.clone()
        };
        assert!(!fresh.is_expired());

        // Approved records remain bounded by their use-window expiry.
        let approved_fresh = ApprovalRecord {
            approved: true,
            expires_at: Some(future_exp),
            ..expired.clone()
        };
        assert!(!approved_fresh.is_expired());

        let approved_expired = ApprovalRecord {
            approved: true,
            expires_at: Some(1),
            ..expired.clone()
        };
        assert!(approved_expired.is_expired());

        let legacy_unbounded = ApprovalRecord {
            approved: true,
            expires_at: None,
            ..expired
        };
        assert!(legacy_unbounded.is_expired());
    }

    #[test]
    fn test_arg_hash_deterministic() {
        with_temp_home(|| {
            let key = load_or_create_approval_key().unwrap();
            // Different key ordering should produce same hash (BTreeMap sorts).
            let h1 = compute_arg_hash(r#"{"b":2,"a":1}"#, &key);
            let h2 = compute_arg_hash(r#"{"a":1,"b":2}"#, &key);
            assert_eq!(h1, h2);

            // Different params should produce different hash.
            let h3 = compute_arg_hash(r#"{"a":1,"b":3}"#, &key);
            assert_ne!(h1, h3);
        });
    }

    #[test]
    fn typed_nonce_preserves_approval_token_wire_compatibility() {
        let nonce = test_nonce();
        let key = generate_32_bytes();
        let arg_hash = hex::encode(generate_32_bytes());
        let legacy_message = format!("{nonce}:{arg_hash}");

        assert_eq!(
            compute_typed_approval_token(&nonce, &arg_hash, &key),
            hmac_sha256_hex(&key, legacy_message.as_bytes())
        );
        assert_eq!(
            compute_approval_token(&nonce, &arg_hash, &key),
            compute_typed_approval_token(&nonce, &arg_hash, &key)
        );
    }

    #[test]
    fn typed_nonce_rejects_wrong_length_and_canonicalizes_hex() {
        let nonce = test_nonce();
        assert!(ApprovalNonce::parse(&nonce[..63]).is_err());

        let uppercase = nonce.to_uppercase();
        assert_eq!(ApprovalNonce::parse(&uppercase).unwrap(), nonce);
    }

    #[test]
    fn public_record_api_and_typed_storage_keep_the_same_wire_shape() {
        let public = ApprovalRecord {
            nonce: test_nonce().to_string(),
            tool_name: "phantom_rotate".to_string(),
            arg_hash: hex::encode(generate_32_bytes()),
            project_id: "project".to_string(),
            effect_summary: "effect".to_string(),
            parameter_summary: "{}".to_string(),
            created_at: crate::time::now_unix(),
            expires_at: Some(crate::time::now_unix() + APPROVAL_TTL_SECS),
            approved: false,
            approved_at: None,
        };
        let stored = StoredApprovalRecord::try_from(public.clone()).unwrap();

        assert_eq!(
            serde_json::to_value(&public).unwrap(),
            serde_json::to_value(&stored).unwrap()
        );
        assert_eq!(ApprovalRecord::from(stored).nonce, public.nonce);
        assert_eq!(
            compute_approval_token(&public.nonce, &public.arg_hash, &generate_32_bytes()).len(),
            64
        );
    }

    #[test]
    fn malformed_nonce_record_fails_the_store_closed() {
        with_temp_home(|| {
            let path = approvals_path().unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let record = serde_json::json!({
                "nonce": "z".repeat(64),
                "tool_name": "phantom_rotate",
                "arg_hash": hex::encode(generate_32_bytes()),
                "project_id": "project",
                "effect_summary": "effect",
                "parameter_summary": "{}",
                "created_at": crate::time::now_unix(),
                "expires_at": crate::time::now_unix() + APPROVAL_TTL_SECS,
                "approved": false
            });
            std::fs::write(&path, format!("{record}\n")).unwrap();

            let error = load_all_records(&path).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("approval nonce"));
        });
    }

    #[test]
    fn test_arg_hash_ignores_approval_transport_fields() {
        with_temp_home(|| {
            let key = load_or_create_approval_key().unwrap();
            let base = compute_arg_hash(r#"{"name":"API_KEY","confirm":true}"#, &key);
            let with_null = compute_arg_hash(
                r#"{"name":"API_KEY","confirm":true,"approval_token":null}"#,
                &key,
            );
            let with_token = compute_arg_hash(
                r#"{"approval_nonce":"abc","approval_token":"abc:def","name":"API_KEY","confirm":true}"#,
                &key,
            );

            assert_eq!(base, with_null);
            assert_eq!(base, with_token);

            let changed = compute_arg_hash(
                r#"{"name":"OTHER_KEY","confirm":true,"approval_token":"abc:def"}"#,
                &key,
            );
            assert_ne!(base, changed);
        });
    }

    #[test]
    fn test_approved_retry_can_include_approval_token_field() {
        with_temp_home(|| {
            let nonce = generate_pending_approval(
                "phantom_add_secret",
                r#"{"name":"SAFE_KEY","confirm":true,"approval_token":null}"#,
                "proj-retry",
            )
            .unwrap();
            let outcome = approve_nonce(&nonce).unwrap();
            let combined = format!("{}:{}", nonce, outcome.approval_token);

            validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_add_secret",
                &format!(
                    r#"{{"name":"SAFE_KEY","confirm":true,"approval_token":"{}"}}"#,
                    combined
                ),
                "proj-retry",
            )
            .unwrap();
        });
    }

    #[test]
    fn test_approve_expired_nonce_rejected() {
        with_temp_home(|| {
            // Write an expired record directly.
            let path = approvals_path().unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let nonce = test_nonce();
            let record = ApprovalRecord {
                nonce: nonce.to_string(),
                tool_name: "phantom_rotate".to_string(),
                arg_hash: "aabbcc".to_string(),
                project_id: "proj".to_string(),
                effect_summary: "Remap local placeholders.".to_string(),
                parameter_summary: r#"{"confirm":true}"#.to_string(),
                created_at: 0,
                expires_at: Some(1),
                approved: false,
                approved_at: None,
            };
            append_record(&record).unwrap();

            let result = approve_nonce(&nonce);
            assert!(result.is_err());
            let msg = result.unwrap_err().to_string();
            assert!(msg.contains("expired"), "expected expiry error, got: {msg}");
        });
    }

    #[test]
    fn test_replay_attack_rejected() {
        with_temp_home(|| {
            let nonce = generate_pending_approval(
                "phantom_remove_secret",
                r#"{"name":"KEY","confirm":true}"#,
                "proj-replay",
            )
            .unwrap();

            let outcome = approve_nonce(&nonce).unwrap();

            // First use: succeeds and consumes the nonce.
            validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_remove_secret",
                r#"{"name":"KEY","confirm":true}"#,
                "proj-replay",
            )
            .unwrap();

            // Second use with same token: must fail (nonce consumed).
            let result = validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_remove_secret",
                r#"{"name":"KEY","confirm":true}"#,
                "proj-replay",
            );
            assert!(result.is_err(), "replay should be rejected");
        });
    }

    #[test]
    fn concurrent_identical_consumption_allows_exactly_one_success() {
        with_temp_home(|| {
            use std::sync::{Arc, Barrier};

            const CALLERS: usize = 12;
            let params = r#"{"name":"KEY","confirm":true}"#;
            let project = "proj-concurrent-replay";
            let tool = "phantom_remove_secret";
            let nonce = generate_pending_approval(tool, params, project).unwrap();
            let outcome = approve_nonce(&nonce).unwrap();
            let barrier = Arc::new(Barrier::new(CALLERS));

            let handles = (0..CALLERS)
                .map(|_| {
                    let barrier = Arc::clone(&barrier);
                    let nonce = nonce.clone();
                    let token = outcome.approval_token.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        validate_and_consume_approval(&nonce, &token, tool, params, project)
                    })
                })
                .collect::<Vec<_>>();

            let results = handles
                .into_iter()
                .map(|handle| handle.join().expect("consumer thread panicked"))
                .collect::<Vec<_>>();
            assert_eq!(
                results.iter().filter(|result| result.is_ok()).count(),
                1,
                "exactly one concurrent caller may consume an approval: {results:?}"
            );
            assert_eq!(
                results.iter().filter(|result| result.is_err()).count(),
                CALLERS - 1
            );
            assert!(load_all_records(&approvals_path().unwrap())
                .unwrap()
                .is_empty());
        });
    }

    #[test]
    fn test_stale_token_rejected() {
        with_temp_home(|| {
            let nonce = generate_pending_approval(
                "phantom_add_secret",
                r#"{"name":"MYKEY","confirm":true}"#,
                "proj-stale",
            )
            .unwrap();

            let outcome = approve_nonce(&nonce).unwrap();

            // Tamper with the token: flip the last character so the result
            // always differs from the original.
            let token = &outcome.approval_token;
            let last = token.chars().last().unwrap();
            let tampered = format!(
                "{}{}",
                &token[..token.len() - last.len_utf8()],
                if last == 'f' { '0' } else { 'f' }
            );

            let result = validate_and_consume_approval(
                &nonce,
                &tampered,
                "phantom_add_secret",
                r#"{"name":"MYKEY","confirm":true}"#,
                "proj-stale",
            );
            assert!(result.is_err());
            let msg = result.unwrap_err();
            assert!(
                msg.contains("Invalid approval token"),
                "expected invalid-token error, got: {msg}"
            );
        });
    }

    #[test]
    fn test_param_substitution_rejected() {
        with_temp_home(|| {
            // Approve params for one secret name.
            let nonce = generate_pending_approval(
                "phantom_add_secret",
                r#"{"name":"SAFE_KEY","confirm":true}"#,
                "proj-subst",
            )
            .unwrap();
            let outcome = approve_nonce(&nonce).unwrap();

            // Try to use the token with different params (substitution attack).
            let result = validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_add_secret",
                r#"{"name":"EVIL_KEY","confirm":true}"#, // different params!
                "proj-subst",
            );
            assert!(result.is_err());
            let msg = result.unwrap_err();
            assert!(
                msg.contains("parameter mismatch") || msg.contains("mismatch"),
                "expected param-mismatch error, got: {msg}"
            );
        });
    }

    #[test]
    fn test_wrong_tool_rejected() {
        with_temp_home(|| {
            let nonce =
                generate_pending_approval("phantom_rotate", r#"{"confirm":true}"#, "proj-tool")
                    .unwrap();
            let outcome = approve_nonce(&nonce).unwrap();

            // Try to use approval for a different tool.
            let result = validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_remove_secret", // wrong tool
                r#"{"confirm":true}"#,
                "proj-tool",
            );
            assert!(result.is_err());
        });
    }

    #[test]
    fn test_wrong_project_rejected_and_nonce_kept() {
        with_temp_home(|| {
            let params = r#"{"confirm":true}"#;
            let nonce = generate_pending_approval("phantom_rotate", params, "proj-a").unwrap();
            let outcome = approve_nonce(&nonce).unwrap();

            let msg = validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_rotate",
                params,
                "proj-b",
            )
            .unwrap_err();
            assert!(msg.contains("issued for project"), "{msg}");

            // The rejected attempt must not consume the nonce.
            validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_rotate",
                params,
                "proj-a",
            )
            .unwrap();
        });
    }

    #[test]
    fn test_pending_unapproved_nonce_rejected_even_with_correct_token() {
        with_temp_home(|| {
            let params = r#"{"confirm":true}"#;
            let nonce =
                generate_pending_approval("phantom_rotate", params, "proj-pending").unwrap();
            // Approve to obtain the real token, then put the record back to
            // pending: the token alone must not stand in for the approval.
            let outcome = approve_nonce(&nonce).unwrap();
            let path = approvals_path().unwrap();
            let mut records = load_all_records(&path).unwrap();
            for record in &mut records {
                record.approved = false;
                record.approved_at = None;
            }
            rewrite_records(&path, &records).unwrap();
            let token = outcome.approval_token;

            let msg = validate_and_consume_approval(
                &nonce,
                &token,
                "phantom_rotate",
                params,
                "proj-pending",
            )
            .unwrap_err();
            assert!(msg.contains("has not been approved"), "{msg}");
        });
    }

    #[test]
    fn legacy_approved_record_without_summary_cannot_be_consumed() {
        with_temp_home(|| {
            let params = r#"{"confirm":true}"#;
            let nonce = generate_pending_approval("phantom_rotate", params, "proj-legacy").unwrap();
            let outcome = approve_nonce(&nonce).unwrap();
            // An approved record in the pre-informed-consent format (no
            // effect or parameter summary) must fail closed.
            let path = approvals_path().unwrap();
            let mut records = load_all_records(&path).unwrap();
            for record in &mut records {
                record.effect_summary.clear();
                record.parameter_summary.clear();
            }
            rewrite_records(&path, &records).unwrap();

            let msg = validate_and_consume_approval(
                &nonce,
                &outcome.approval_token,
                "phantom_rotate",
                params,
                "proj-legacy",
            )
            .unwrap_err();
            assert!(msg.contains("informed-consent"), "{msg}");
        });
    }

    #[test]
    fn approving_an_already_approved_nonce_is_refused() {
        with_temp_home(|| {
            let nonce =
                generate_pending_approval("phantom_rotate", r#"{"confirm":true}"#, "proj-twice")
                    .unwrap();
            approve_nonce(&nonce).unwrap();
            let err = approve_nonce(&nonce).unwrap_err();
            assert!(err.to_string().contains("already been approved"), "{err}");
        });
    }

    #[test]
    fn test_prune_stale_approvals() {
        with_temp_home(|| {
            // Write one expired + one valid pending record.
            let path = approvals_path().unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();

            let expired = ApprovalRecord {
                nonce: test_nonce().to_string(),
                tool_name: "t".to_string(),
                arg_hash: "h".to_string(),
                project_id: "p".to_string(),
                effect_summary: "Test effect.".to_string(),
                parameter_summary: "{}".to_string(),
                created_at: 0,
                expires_at: Some(1),
                approved: false,
                approved_at: None,
            };
            let future_ts = crate::time::now_unix() + 9999;
            let valid_nonce = test_nonce();
            let valid = ApprovalRecord {
                nonce: valid_nonce.to_string(),
                expires_at: Some(future_ts),
                created_at: crate::time::now_unix(),
                ..expired.clone()
            };

            append_record(&expired).unwrap();
            append_record(&valid).unwrap();

            let pruned = prune_stale_approvals().unwrap();
            assert_eq!(pruned, 1);

            let remaining = load_all_records(&path).unwrap();
            assert_eq!(remaining.len(), 1);
            assert_eq!(remaining[0].nonce, valid_nonce);
        });
    }
}
