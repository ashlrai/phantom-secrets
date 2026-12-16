// ── Parameter schemas ────────────────────────────────────────────────
//
// All mutating tools include a `confirm: bool` field that defaults to
// false. The MCP server returns INVALID_PARAMS unless the calling agent
// explicitly sets `confirm: true` — defends against prompt-injected
// instructions in project content silently mutating state.
//
// In addition, mutating tools include an optional `approval_token` field.
// When absent, the MCP server generates a nonce and returns INVALID_PARAMS
// instructing the user to run `phantom mcp-approve <NONCE>`.  When present,
// the server validates and consumes the nonce before executing the operation.
// Format: "<nonce_hex>:<approval_token_hex>"  (both produced by mcp-approve).

#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum EngineeringDoPhase {
    /// Canonicalize and report one exact closed action without executing it.
    #[default]
    Propose,
    /// Reserved for the future sealed runtime. Currently always denied.
    Execute,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EngineeringDoParams {
    /// `propose` (default) or `execute` (currently hard denied).
    #[serde(default)]
    pub phase: EngineeringDoPhase,
    /// One closed Cargo engineering action. Arbitrary shell commands are not representable.
    pub action: phantom_runtime::EngineeringAction,
}

#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SetupWorkspacePhase {
    /// Inspect and return the current value-blind sealed plan.
    #[default]
    Propose,
    /// Create a bearerless request for trusted-terminal application.
    RequestApply,
    /// Read authenticated, value-free request status.
    Status,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetupWorkspaceParams {
    /// `propose` (default), `request_apply`, or `status`.
    #[serde(default)]
    pub phase: SetupWorkspacePhase,
    /// Exact plan digest returned by the latest propose phase.
    #[serde(default)]
    pub plan_id: Option<String>,
    /// Exact keyed pre-state digest returned by the latest propose phase.
    #[serde(default)]
    pub pre_state_id: Option<String>,
    /// Bearerless request identifier returned by request_apply.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Required for phases that persist machine-local state (`propose` when the
    /// plan-seal key has not been provisioned, and every `request_apply`).
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

/// Dual approval gate for tools whose only inputs are authority controls.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalParams {
    /// Required. Must be true before the provider or persistent-state effect.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct InitParams {
    /// Path to the .env file (defaults to .env in current directory)
    #[serde(default = "default_env_path")]
    pub env_path: String,
    /// Required. Must be true because init stores secrets and rewrites .env.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    /// Format: "<nonce_hex>:<approval_token_hex>".
    #[serde(default)]
    pub approval_token: Option<String>,
}

fn default_env_path() -> String {
    ".env".to_string()
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddSecretParams {
    /// Generate a new 256-bit random secret locally. No value is accepted or returned.
    #[serde(default)]
    pub generate: bool,
    /// Name of the secret (e.g., OPENAI_API_KEY)
    pub name: String,
    /// Required. Must be true — the calling agent must confirm with the user
    /// before invoking this tool. Defends against prompt-injected instructions
    /// in project content (READMEs, issue comments, dependency docs) silently
    /// mutating the vault.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    /// Format: "<nonce_hex>:<approval_token_hex>".
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AddSecretInteractiveParams {
    /// Name of the secret to add (e.g., OPENAI_API_KEY). Must match
    /// `[A-Za-z_][A-Za-z0-9_]*`. Never pass the secret value.
    pub name: String,
    /// Optional, accepted for compatibility. This tool performs no effect: it
    /// only returns the `phantom add NAME` command for the user to run in a
    /// trusted terminal, so it needs neither confirmation nor approval. Legacy
    /// approval fields from older callers are accepted and ignored.
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RemoveSecretParams {
    /// Name of the secret to remove
    pub name: String,
    /// Required. Must be true — the calling agent must confirm with the user
    /// before invoking this tool. Defends against prompt-injected instructions
    /// deleting secrets.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RotateParams {
    /// Required. Must be true; the calling agent must confirm with the user
    /// before remapping persistent placeholders in the managed dotenv. This
    /// changes no provider credential or lifecycle metadata and does not revoke
    /// a running `phantom exec` session, its proxy bearer, or its loaded vault values.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RotateWithExpiryParams {
    /// Deprecated compatibility field. Must be greater than zero, but a local
    /// Phantom token remap does not renew credential TTL or lifecycle metadata.
    pub days_ttl: u64,
    /// Required. Must be true — the calling agent must confirm with the user
    /// before remapping all local Phantom tokens (invalidating cached
    /// placeholders). Provider credentials and expiry metadata remain unchanged.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct ListWithExpiryParams {
    /// Include TTL/expiry status for each secret (countdown, expired flag, etc.)
    #[serde(default = "default_true")]
    pub show_expiry: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct CloudPushParams {
    /// Required. Must be true — the calling agent must confirm with the user
    /// before invoking this tool. A push overwrites the cloud copy of the
    /// project's vault; damage from a prompt-injected push propagates to every
    /// machine that later pulls.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct CloudPullParams {
    /// Declare overwrite of existing local secrets (default: false). This does
    /// not bypass confirmation or out-of-band approval. With false, skipped
    /// entries retain the prior merge base and block push until reconciliation.
    #[serde(default)]
    pub force: bool,
    /// Required. Must be true — the calling agent must confirm with the user
    /// before invoking this tool. A pull writes entries into the local vault;
    /// force declares which reviewed entries may be overwritten.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct CopySecretParams {
    /// Name of the secret to copy from the current project
    pub name: String,
    /// Path to the target project directory (must be phantom-initialized).
    /// `..` segments are rejected to prevent prompt-injected target-dir
    /// obfuscation; pass the full destination path explicitly.
    pub target_dir: String,
    /// Optional new name for the secret in the target project. Copy refuses
    /// if the target vault, lifecycle config, or managed dotenv already owns
    /// this name; there is no overwrite mode.
    pub rename: Option<String>,
    /// Required. Must be true — the calling agent must confirm with the user
    /// before invoking this tool. Copying writes secrets into another vault,
    /// which an attacker can use as an exfiltration primitive.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct DoctorParams {
    /// Auto-fix safe issues (install hooks, generate .env.example, etc.)
    #[serde(default)]
    pub fix: bool,
    /// Required when fix=true because files may be created or modified.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`. Only
    /// required when fix=true (read-only doctor runs do not need approval).
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct WhyParams {
    /// Environment variable name to explain
    pub key: String,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct WrapParams {
    /// Only wrap specific scripts (by name). If empty, uses default heuristic.
    #[serde(default)]
    pub only: Vec<String>,
    /// Skip specific scripts (by name)
    #[serde(default)]
    pub skip: Vec<String>,
    /// Required. Must be true because this modifies package.json.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct UnwrapParams {
    /// Required. Must be true because this modifies package.json.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct CheckParams {
    /// Check if phantom tokens are in environment without proxy running
    #[serde(default)]
    pub runtime: bool,
    /// Scan one agent log or transcript. Reports the file, line, and credential
    /// shape only. Never a secret value. Cannot be combined with runtime=true.
    #[serde(default)]
    pub log_path: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct EnvParams {
    /// Output file name (defaults to .env.example)
    #[serde(default = "default_example_output")]
    pub output: String,
    /// Required. Must be true because this writes an env example file.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

fn default_example_output() -> String {
    ".env.example".to_string()
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct SyncParams {
    /// Platform to show: `vercel` or `railway` (case-insensitive). Omit it, or pass an empty string, to show every configured target. Any other value is refused.
    #[serde(default)]
    pub platform: Option<String>,
    /// Override project ID for this sync
    #[serde(default)]
    pub project_id: Option<String>,
}

// ── Team operations ──────────────────────────────────────────────────

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct TeamCreateParams {
    /// Name for the new team (human-readable label)
    pub name: String,
    /// Required. Must be true — confirms the user wants to request a new team
    /// from a separately commissioned hosted Pro pilot. This is not evidence
    /// of current public entitlement or self-serve billing.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TeamIdParams {
    /// Team identifier (UUID)
    pub team_id: String,
    /// Required for mutating operations that publish local key material.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct TeamInviteParams {
    /// Team identifier (UUID)
    pub team_id: String,
    /// GitHub username of the user to invite (no @ prefix)
    pub github_login: String,
    /// Role to assign. Hosted invitations accept only `member` or `admin`;
    /// ownership transfer is a separate lifecycle operation and is not exposed.
    #[serde(default)]
    pub role: TeamInviteRole,
    /// Required. Must be true — confirms the user wants to add this person
    /// to the team. Defends against prompt-injected instructions silently
    /// expanding team membership.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(
    Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum TeamInviteRole {
    #[default]
    Member,
    Admin,
}

impl TeamInviteRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Admin => "admin",
        }
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct TeamVaultParams {
    /// Team identifier (UUID)
    pub team_id: String,
    /// Required. Must be true — push/pull mutates the team's shared vault
    /// (push) or overwrites local secrets with the team copy (pull). Both
    /// are write operations that need user consent.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

// ── Validation ───────────────────────────────────────────────────────

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct ValidateSecretParams {
    /// Name of the secret to query validation status for (e.g. OPENAI_API_KEY).
    /// Never the value — this tool only reads stored metadata.
    pub name: String,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidateAllParams {
    /// Maximum number of concurrent validation jobs (default: 4, max: 16).
    #[serde(default = "default_validate_jobs")]
    pub jobs: usize,
    /// Required because validation retrieves credentials, calls provider APIs,
    /// and persists the value-free result metadata.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

fn default_validate_jobs() -> usize {
    4
}

// ── Audit analytics ──────────────────────────────────────────────────

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AuditStatsParams {
    /// Time period to analyse: "7d", "30d", or "all". Defaults to "all".
    #[serde(default = "default_audit_period")]
    pub period: String,
    /// Only include secrets whose anomaly score is at or above this threshold
    /// (range 0.0–1.0; other values are clamped into it). Omit or set to 0.0
    /// to return all secrets.
    #[serde(default)]
    pub min_anomaly_score: Option<f64>,
}

fn default_audit_period() -> String {
    "all".to_string()
}

// ── Audit & compliance tools ──────────────────────────────────────────

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AuditRecentParams {
    /// Maximum number of recent audit events to return (default: 20, max: 200).
    #[serde(default = "default_audit_recent_n")]
    pub n: usize,
    /// Filter by operation name prefix (e.g. "vault.retrieve", "cloud"). Omit for all ops.
    #[serde(default)]
    pub op_filter: Option<String>,
    /// Filter by secret name (exact match). Omit for all secrets.
    #[serde(default)]
    pub name_filter: Option<String>,
}

fn default_audit_recent_n() -> usize {
    20
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AuditAnomaliesParams {
    /// Time period to analyse: "7d", "30d", or "all". Defaults to "30d".
    #[serde(default = "default_anomalies_period")]
    pub period: String,
    /// Minimum anomaly score to include (0.0–1.0; other values are clamped
    /// into it). Defaults to 0.4.
    #[serde(default = "default_min_anomaly")]
    pub min_score: f64,
    /// Maximum findings to return, highest scores kept (default: 1000;
    /// values above 10000 are treated as 10000). A 1 MiB response ceiling
    /// may return fewer; total_findings stays exact and records_truncated
    /// then says so.
    #[serde(default = "default_analytics_max_records")]
    pub max_records: u32,
}

fn default_anomalies_period() -> String {
    "30d".to_string()
}

fn default_min_anomaly() -> f64 {
    0.4
}

/// Parameters for `phantom_audit_anomalies_realtime` — windowed, per-second
/// rate-based anomaly check against the current audit log state.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AuditAnomaliesRealtimeParams {
    /// Filter to a single secret name. Omit to check all secrets.
    #[serde(default)]
    pub name: Option<String>,
    /// Minimum anomaly score (0.0–1.0; other values are clamped into it) to
    /// include in results. Defaults to 0.5.
    #[serde(default = "default_realtime_threshold")]
    pub threshold: f64,
    /// Override: max accesses allowed within any rolling 1-hour window before
    /// flagging a rate spike. Defaults to 100.
    #[serde(default)]
    pub max_accesses_per_hour: Option<u64>,
    /// Override: number of consecutive quiet days after which a re-access
    /// triggers a quiet-period alert. Defaults to 7.
    #[serde(default)]
    pub max_consecutive_quiet_days: Option<u64>,
    /// Maximum findings to return, highest scores kept (default: 1000;
    /// values above 10000 are treated as 10000). A 1 MiB response ceiling
    /// may return fewer; total_findings stays exact and records_truncated
    /// then says so.
    #[serde(default = "default_analytics_max_records")]
    pub max_records: u32,
}

fn default_realtime_threshold() -> f64 {
    0.5
}

// ── Audit analytics (full export) ────────────────────────────────────

/// Parameters for `phantom_audit_analytics` — full analytics + access-record export.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AuditAnalyticsParams {
    /// Time window in days (default: 30): exactly the last N days of events.
    /// 0 means all available history.
    #[serde(default = "default_analytics_window")]
    pub window_days: u32,
    /// Only include secrets whose anomaly score is at or above this threshold
    /// (range 0.0–1.0; other values are clamped into it). Omit to return all
    /// secrets.
    #[serde(default)]
    pub min_anomaly_score: Option<f64>,
    /// Output format: "json" (default) or "csv", case-insensitive. Other
    /// values are rejected with an invalid-params error.
    #[serde(default = "default_analytics_format")]
    pub format: String,
    /// Maximum access records to return, newest kept (default: 1000; values
    /// above 10000 are treated as 10000). A 1 MiB response ceiling may return
    /// fewer; records_truncated and records_total then say so.
    #[serde(default = "default_analytics_max_records")]
    pub max_records: u32,
}

fn default_analytics_window() -> u32 {
    30
}

pub fn default_analytics_max_records() -> u32 {
    1_000
}

fn default_analytics_format() -> String {
    "json".to_string()
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct ComplianceStatusParams {
    // No parameters needed — reads project state and global audit state.
}

// ── Leak incident correlation ─────────────────────────────────────────────────

/// Parameters for `phantom_audit_incidents`.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AuditIncidentsParams {
    /// Only return incidents whose confidence score is at or above this value
    /// (range 0.0–1.0). Defaults to 0.7.
    #[serde(default = "default_min_confidence")]
    pub min_confidence: f64,
    /// Maximum entries in each of incidents and uncorrelated_incidents,
    /// most confident kept (default: 1000; values above 10000 are treated as
    /// 10000). A 1 MiB response ceiling may return fewer; incident_count and
    /// uncorrelated_count stay exact and records_truncated then says so.
    #[serde(default = "default_analytics_max_records")]
    pub max_records: u32,
}

fn default_min_confidence() -> f64 {
    0.7
}

// ── Real-time leak incident dashboard ────────────────────────────────────────

/// Parameters for `phantom_leak_incidents_realtime`.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeakIncidentsRealtimeParams {
    /// Only return incidents whose confidence score is at or above this value
    /// (range 0.0–1.0). Defaults to 0.5 per spec (active incident threshold).
    #[serde(default = "default_realtime_min_confidence")]
    pub min_confidence: f64,
    /// Maximum entries in each of incidents and uncorrelated_incidents,
    /// most confident kept (default: 1000; values above 10000 are treated as
    /// 10000). A 1 MiB response ceiling may return fewer; incident_count and
    /// uncorrelated_count stay exact and records_truncated then says so.
    #[serde(default = "default_analytics_max_records")]
    pub max_records: u32,
}

fn default_realtime_min_confidence() -> f64 {
    0.5
}

// ── Leak incident alert records ──────────────────────────────────────────────

/// Parameters for `phantom_audit_alerts`.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditAlertsParams {
    /// Maximum number of recent alerts to return (default: 50).
    #[serde(default = "default_alerts_last")]
    pub last: usize,
    /// If true, re-run the leak correlation engine and emit pending alerts
    /// before returning the list. Default: false.
    #[serde(default)]
    pub backfill: bool,
    /// Required when `backfill=true` because correlation state and alert
    /// records may be persisted and notification backends may be called.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

fn default_alerts_last() -> usize {
    50
}

// ── Audit export & compliance report ─────────────────────────────────

/// Parameters for `phantom_audit_export_report`.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditExportReportParams {
    /// Action: "export" to get raw rows as CSV/JSON, or "report" to get a
    /// full compliance report. Default: "report".
    #[serde(default = "default_export_action")]
    pub action: String,
    /// Output format: "csv" or "json", case-insensitive. Default: "json".
    /// Other values are rejected with an invalid-params error.
    #[serde(default = "default_export_format_for_report")]
    pub format: String,
    /// Start date inclusive (YYYY-MM-DD). Omit for no lower bound.
    #[serde(default)]
    pub from: Option<String>,
    /// End date inclusive (YYYY-MM-DD). Omit for no upper bound.
    #[serde(default)]
    pub to: Option<String>,
    /// Filter rows to this secret name only (exact match). Omit for all secrets.
    #[serde(default)]
    pub secret_name: Option<String>,
    /// Filter rows to operations containing this string. Omit for all ops.
    #[serde(default)]
    pub operation: Option<String>,
    /// Maximum audit rows `action="export"` returns, newest kept, and
    /// maximum entries in each list of the returned `action="report"`
    /// (default: 1000; values above 10000 are treated as 10000). A 1 MiB
    /// response ceiling may return fewer; records_truncated and the totals
    /// then say so. A saved report is always complete.
    #[serde(default = "default_analytics_max_records")]
    pub max_records: u32,
    /// Save the compliance report to ~/.phantom/reports/ (report action only).
    #[serde(default)]
    pub save: bool,
    /// Required when `save=true` because a report is persisted to disk.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

fn default_export_action() -> String {
    "report".to_string()
}

fn default_export_format_for_report() -> String {
    "json".to_string()
}

// ── Hotspot alert tool ────────────────────────────────────────────────────────

/// Parameters for `phantom_audit_hotspot_alerts` — inspect and acknowledge
/// per-secret access-velocity spike alerts.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditHotspotAlertsParams {
    /// If set, only return alerts for this specific secret name.
    #[serde(default)]
    pub secret_name: Option<String>,
    /// If true, acknowledge (clear) all returned unacked alerts.
    /// Default: false (read-only inspection).
    #[serde(default)]
    pub ack: bool,
    /// If > 0 and `ack` is true, snooze the alert for this many seconds instead
    /// of fully acknowledging it. Default: 0 (full ack when `ack` is true).
    #[serde(default)]
    pub snooze_seconds: u64,
    /// Include already-acknowledged or snoozed alerts in the response.
    /// Default: false (only unacked alerts).
    #[serde(default)]
    pub include_acked: bool,
    /// Required when `ack=true` because acknowledgement state is persisted.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

// ── Validation scheduler ──────────────────────────────────────────────

/// Parameters for `phantom_validation_schedule` (get/set schedule).
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidationScheduleParams {
    /// New schedule interval to set: "hourly", "6h", "daily", "daily@2am",
    /// "weekly", "disabled". Omit to read the current schedule only.
    #[serde(default)]
    pub interval: Option<String>,
    /// Required when `interval` is present because scheduler state is persisted.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

/// Parameters for `phantom_validation_history`.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct ValidationHistoryParams {
    /// Maximum number of recent runs to return (default: 20, max: 100).
    #[serde(default = "default_history_limit")]
    pub limit: usize,
}

fn default_history_limit() -> usize {
    20
}

// ── Shadow rotation ───────────────────────────────────────────────────

/// Deprecated compatibility parameters for the hard-denied shadow path.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RotateWithCandidateParams {
    /// Ignored compatibility field. No candidate is created.
    pub name: String,
    /// Ignored compatibility field. No candidate TTL is created.
    #[serde(default)]
    pub auto_promote_ttl_secs: Option<u64>,
    /// Ignored compatibility field. The tool is always denied.
    #[serde(default)]
    pub confirm: bool,
    /// Ignored compatibility field. No approval can enable this tool.
    #[serde(default)]
    pub approval_token: Option<String>,
}

/// Deprecated compatibility parameters for the hard-denied promotion path.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RotatePromoteParams {
    /// Ignored compatibility field. No candidate is promoted.
    pub name: String,
    /// Ignored compatibility field. The tool is always denied.
    #[serde(default)]
    pub confirm: bool,
    /// Ignored compatibility field. No approval can enable this tool.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RotationDueParams {
    /// Warn when expiry is within this many days. Defaults to 7.
    #[serde(default = "default_warn_days")]
    pub warn_days: u64,
}

fn default_warn_days() -> u64 {
    7
}

// ── Expiry check & auto-rotate ────────────────────────────────────────

/// Parameters for `phantom_secrets_expiry_check`.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct ExpiryCheckParams {
    /// Warn about secrets expiring within this many days (default: 7).
    /// Set to 0 to return only already-expired secrets.
    #[serde(default = "default_warn_days")]
    pub days: u64,
}

// ── Per-secret rotation schedule & expiry policy ──────────────────────

/// Parameters for `phantom_rotation_schedule_next`.
///
/// Returns the next scheduled rotation time (ISO-8601 + Unix epoch) for a
/// named secret, based on its effective `RotationSchedule`.  Read-only; no
/// confirm required.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RotationScheduleNextParams {
    /// Name of the secret to query (e.g. `OPENAI_API_KEY`).
    pub name: String,
}

/// Parameters for `phantom_apply_expiry_policy`.
///
/// Scans the vault, identifies secrets whose TTL has expired, sets
/// `vault_mode = ReadOnly` on each, and returns a list of affected secrets.
/// This is the demotion step that blocks future vault retrieval and new
/// `phantom exec`/foreground `phantom start` mapped-secret preflight. It does
/// not recall values already injected into or cached by running processes.
///
/// Requires `confirm: true` because it writes metadata.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct ApplyExpiryPolicyParams {
    /// Must be `true`.  The caller must obtain user consent before demoting
    /// secrets to read-only mode. New retrieval and process preflight fail;
    /// already injected or cached values are not recalled.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
    /// When `true`, also promote secrets that were previously demoted but have
    /// since been rotated (vault_mode ReadOnly → ReadWrite if `rotated_at` is
    /// more recent than `expires_at`).  Default: `true`.
    #[serde(default = "default_true_flag")]
    pub also_promote_rotated: bool,
}

fn default_true_flag() -> bool {
    true
}

/// Parameters for `phantom_secrets_auto_rotate`.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AutoRotateParams {
    /// Name of the already-protected secret whose local `phm_` placeholder
    /// should be remapped. The provider credential is not rotated.
    pub name: String,
    /// Deprecated compatibility field. `true` is rejected because token
    /// remapping does not create a credential that can truthfully be synced.
    #[serde(default)]
    pub sync: bool,
    /// Required. Must be true; the calling agent must confirm with the user
    /// before remapping a persistent placeholder in the managed dotenv. This
    /// changes no provider credential or lifecycle metadata and does not revoke
    /// a running `phantom exec` session, its proxy bearer, or its loaded vault values.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

// ── Expiry enforcement ────────────────────────────────────────────────────────

/// Parameters for `phantom_expiry_enforce`.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct PhantomExpiryEnforceParams {
    /// If true, also treat secrets with no expiry policy as violations.
    /// Defaults to false (permissive: only hard-expired secrets are reported).
    #[serde(default)]
    pub fail_closed: bool,
}

// ── Provider-specific rotation ────────────────────────────────────────────────

/// Parameters for `phantom_rotate_provider`.
///
/// Compatibility parameters for the shipped hard-denial boundary. Automated
/// live provider issuance is disabled before credential or network access until
/// a durable value-free recovery handle and verified abort path exist. No
/// secret value is accepted or returned.
#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RotateProviderParams {
    /// Name of the secret to rotate (e.g. `STRIPE_SECRET_KEY`).
    pub name: String,
    /// Which provider to use: `"stripe"`, `"github"`, `"aws"`, `"google"`,
    /// or `"vercel"`. When set, it must match the `provider` field in the
    /// secret's `[phantom.secrets.{name}.rotation_provider]` config block.
    /// Optional — when omitted, the provider is resolved from that config
    /// block in `.phantom.toml`.
    #[serde(default)]
    pub provider: Option<String>,
    /// Required. Must be `true` — the calling agent must confirm with the
    /// user before rotating a live credential. Vendor rotation calls
    /// external APIs and permanently invalidates the current key.
    #[serde(default)]
    pub confirm: bool,
    /// Out-of-band approval token from `phantom mcp-approve <NONCE>`.
    /// Format: `"<nonce_hex>:<approval_token_hex>"`.
    #[serde(default)]
    pub approval_token: Option<String>,
}

#[cfg(test)]
mod tests {
    //! Wire contract of the tool inputs: what an agent can omit, what it can
    //! not smuggle in, and that a mutating call never defaults to approved.
    use super::*;
    use serde_json::json;

    #[test]
    fn mutating_tools_default_to_unconfirmed_and_unapproved() {
        let add: AddSecretParams = serde_json::from_value(json!({"name": "K"})).unwrap();
        assert!(!add.confirm && !add.generate && add.approval_token.is_none());
        let rm: RemoveSecretParams = serde_json::from_value(json!({"name": "K"})).unwrap();
        assert!(!rm.confirm && rm.approval_token.is_none());
        let rot: RotateParams = serde_json::from_value(json!({})).unwrap();
        assert!(!rot.confirm && rot.approval_token.is_none());
        let push: CloudPushParams = serde_json::from_value(json!({})).unwrap();
        assert!(!push.confirm && push.approval_token.is_none());
        let init: InitParams = serde_json::from_value(json!({})).unwrap();
        assert!(!init.confirm && init.approval_token.is_none());
        let ok: ApprovalParams = serde_json::from_value(json!({})).unwrap();
        assert!(!ok.confirm && ok.approval_token.is_none());
        let validate: ValidateAllParams = serde_json::from_value(json!({})).unwrap();
        assert!(!validate.confirm && validate.approval_token.is_none());
    }

    #[test]
    fn required_fields_cannot_be_omitted() {
        assert!(serde_json::from_value::<AddSecretParams>(json!({})).is_err());
        assert!(serde_json::from_value::<RemoveSecretParams>(json!({})).is_err());
        assert!(
            serde_json::from_value::<RotateWithExpiryParams>(json!({"confirm": true})).is_err()
        );
        assert!(serde_json::from_value::<ValidateSecretParams>(json!({})).is_err());
    }

    #[test]
    fn strict_params_reject_unknown_fields_such_as_a_value() {
        // An agent must never be able to pass a secret value through a field
        // the schema does not declare.
        for bad in [
            json!({"name": "K", "value": "x"}),
            json!({"name": "K", "secret": "x"}),
        ] {
            assert!(serde_json::from_value::<AddSecretParams>(bad).is_err());
        }
        assert!(
            serde_json::from_value::<ApprovalParams>(json!({"confirm": true, "x": 1})).is_err()
        );
        assert!(serde_json::from_value::<ValidateAllParams>(json!({"extra": 1})).is_err());
        assert!(serde_json::from_value::<SetupWorkspaceParams>(json!({"bogus": 1})).is_err());
        assert!(serde_json::from_value::<EngineeringDoParams>(json!({"bogus": 1})).is_err());
    }

    #[test]
    fn defaults_are_the_documented_ones() {
        let init: InitParams = serde_json::from_value(json!({})).unwrap();
        assert_eq!(init.env_path, ".env");
        let env: EnvParams = serde_json::from_value(json!({})).unwrap();
        assert_eq!(env.output, ".env.example");
        let v: ValidateAllParams = serde_json::from_value(json!({})).unwrap();
        assert_eq!(v.jobs, 4);
        let list: ListWithExpiryParams = serde_json::from_value(json!({})).unwrap();
        assert!(list.show_expiry);
        let stats: AuditStatsParams = serde_json::from_value(json!({})).unwrap();
        assert_eq!(stats.period, "all");
        assert_eq!(stats.min_anomaly_score, None);
        let a: AuditAnalyticsParams = serde_json::from_value(json!({})).unwrap();
        assert_eq!(
            (a.window_days, a.format.as_str(), a.max_records),
            (30, "json", 1_000)
        );
    }

    #[test]
    fn phase_enums_default_to_the_non_executing_phase() {
        assert_eq!(EngineeringDoPhase::default(), EngineeringDoPhase::Propose);
        let s: SetupWorkspaceParams = serde_json::from_value(json!({})).unwrap();
        assert!(matches!(s.phase, SetupWorkspacePhase::Propose));
        assert!(!s.confirm);
        assert!(serde_json::from_value::<SetupWorkspaceParams>(json!({"phase": "apply"})).is_err());
    }
}
