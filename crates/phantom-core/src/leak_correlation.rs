//! Leak Incident Correlation Engine
//!
//! Reads `proxy.response_leak` audit events, groups related leaks by
//! `(secret_name, location)` within time windows, computes incident
//! confidence scores, persists incident summaries to
//! `~/.phantom/leak-incidents.jsonl` with deduplication, and emits
//! warnings to stderr for high-confidence incidents.
//!
//! ## Confidence model
//!
//! | Condition                              | Confidence |
//! |----------------------------------------|------------|
//! | Single `proxy.response_leak` event     | 0.5        |
//! | >3 events for same secret within 1h   | 0.95       |
//! | 2–3 events (linear interpolation)     | 0.5–0.95   |
//!
//! ## Persistence
//!
//! Incidents are appended to `~/.phantom/leak-incidents.jsonl` (one JSON
//! object per line). Deduplication is based on `incident_id`, which is a
//! SHA-256 hash of `(secret_name, location_label, first_seen_ts / 3600)`
//! — so a new incident is created at most once per hour per
//! `(secret, location)` pair.
//!
//! Incidents with `first_seen_ts` older than 24 h are excluded from
//! `LeakCorrelationEngine::active_incidents()`.
//!
//! The proxy only appends audit events; incidents are persisted by an explicit
//! backfill. `LeakCorrelationEngine::uncorrelated_incidents()` correlates the
//! same window in memory, without writing, so read-only queries can report
//! leak events that no backfill has persisted yet.
//!
//! ## Rotation clearing
//!
//! When a secret is rotated (a `vault.store` event is appended after a
//! prior leak incident for the same name), subsequent calls to
//! `active_incidents()` exclude incidents whose `secret_name` has a
//! `vault.store` event newer than the incident's `last_seen_ts`.

use crate::clock::now_unix;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::BufRead;
use std::path::PathBuf;

use crate::home::home_dir;

/// Check a caller-supplied `min_confidence` filter. Confidence scores lie in
/// 0.0..=1.0, so a value above 1.0 hides every incident and reads as "no
/// active leaks"; reject it (and NaN or negatives) instead.
pub fn check_min_confidence(value: f64) -> Result<f64, String> {
    if value.is_finite() && (0.0..=1.0).contains(&value) {
        Ok(value)
    } else {
        Err(format!(
            "min_confidence must be between 0.0 and 1.0 (got {value}); 0.5 is one leak event, 0.95 a repeated leak"
        ))
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Public types
// ──────────────────────────────────────────────────────────────────────────────

/// A correlated leak incident derived from one or more `proxy.response_leak`
/// audit events.
///
/// Secret *values* are never stored here — only the secret *name*.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LeakIncident {
    /// Stable deduplication identifier: SHA-256 hex of
    /// `"{secret_name}\0{location_label}\0{hour_bucket}"`.
    pub incident_id: String,
    /// Secret key name (e.g. `OPENAI_API_KEY`). Never the value.
    pub secret_name: String,
    /// Human-readable location label (e.g. `body`, `header:Authorization`).
    pub location_label: String,
    /// Unix timestamp of the earliest contributing event.
    pub first_seen_ts: u64,
    /// Unix timestamp of the most recent contributing event.
    pub last_seen_ts: u64,
    /// Total number of `proxy.response_leak` events contributing to this
    /// incident.
    pub event_count: usize,
    /// Confidence score in [0.0, 1.0].
    /// Single leak = 0.5; >3 same secret within 1h = 0.95.
    pub confidence: f64,
    /// Human-readable remediation advice.
    pub remediation: String,
}

impl LeakIncident {
    /// Return true if this incident was first seen within the last `window_secs`
    /// seconds.
    pub fn is_within_window(&self, now_ts: u64, window_secs: u64) -> bool {
        now_ts.saturating_sub(self.first_seen_ts) < window_secs
    }
}

/// A raw `proxy.response_leak` event read from the audit log.
#[derive(Debug, Clone)]
struct RawLeakEvent {
    ts: u64,
    secret_name: Option<String>,
    location_label: String,
}

// ──────────────────────────────────────────────────────────────────────────────
// Engine
// ──────────────────────────────────────────────────────────────────────────────

/// Incidents are correlated from, and reported for, this look-back window.
const INCIDENT_WINDOW_SECS: u64 = 24 * 3600;

/// One parse of the audit log: the `proxy.response_leak` events of the last
/// 24 h and the latest `vault.store` time of each secret name. Memory is
/// bounded by the window's leak events plus one entry per stored name; no
/// other line is retained.
#[derive(Debug, Default)]
struct AuditLeakScan {
    now: u64,
    events: Vec<RawLeakEvent>,
    rotation_ts: HashMap<String, u64>,
    audit_log_present: bool,
}

/// Everything a read-only incident query reports, from one audit-log parse.
#[derive(Debug, Default)]
pub struct IncidentView {
    /// Persisted incidents that are still active.
    pub persisted: Vec<LeakIncident>,
    /// The window's leak events that no backfill has persisted, correlated in
    /// memory.
    pub uncorrelated: Vec<LeakIncident>,
    /// Whether the audit log existed when it was scanned.
    pub audit_log_present: bool,
}

/// Correlates `proxy.response_leak` audit events into incidents.
pub struct LeakCorrelationEngine {
    audit_log_path: PathBuf,
    incidents_path: PathBuf,
    /// How many times the audit log was opened, so tests can pin one parse
    /// per query.
    #[cfg(test)]
    audit_log_reads: std::sync::atomic::AtomicUsize,
}

impl LeakCorrelationEngine {
    /// Create a new engine using paths derived from the current `HOME`.
    pub fn new() -> std::io::Result<Self> {
        let home = home_dir()?;
        Ok(Self::with_paths(
            home.join(".phantom").join("audit.log"),
            home.join(".phantom").join("leak-incidents.jsonl"),
        ))
    }

    /// Create an engine pointing at custom paths (used in tests).
    pub fn with_paths(audit_log_path: PathBuf, incidents_path: PathBuf) -> Self {
        Self {
            audit_log_path,
            incidents_path,
            #[cfg(test)]
            audit_log_reads: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Read `proxy.response_leak` events from the audit log within the last
    /// `window_secs` seconds, correlate them into incidents, persist new
    /// incidents, and return all incidents produced in this run.
    ///
    /// For each high-confidence incident (confidence ≥ 0.7) a warning line is
    /// written to stderr.
    pub fn run(&self) -> std::io::Result<Vec<LeakIncident>> {
        // 1. Read the last 24 h of leak events from the audit log.
        let scan = self.scan_audit_log()?;

        // 2. Group by (secret_name, location_label, 1-hour bucket).
        let incidents = correlate(scan.events, scan.now);

        // 3. Load existing incidents for deduplication.
        let existing_ids = self.load_existing_incident_ids()?;

        // 4. Persist new incidents; emit warnings for high-confidence ones.
        let mut new_incidents = Vec::new();
        for inc in incidents {
            if existing_ids.contains(&inc.incident_id) {
                continue; // already persisted
            }
            if inc.confidence >= 0.7 {
                eprintln!(
                    "phantom WARNING: high-confidence leak incident — secret='{}' \
                     location='{}' confidence={:.2} events={} \
                     hint: {}",
                    inc.secret_name,
                    inc.location_label,
                    inc.confidence,
                    inc.event_count,
                    inc.remediation,
                );
            }
            self.append_incident(&inc)?;
            new_incidents.push(inc);
        }

        Ok(new_incidents)
    }

    /// The active-incident list [`Self::incident_view`] returns as `persisted`,
    /// against an audit log already parsed by [`Self::scan_audit_log`]:
    /// incidents stored in `~/.phantom/leak-incidents.jsonl` whose
    /// `first_seen_ts` is within the last 24 h and whose secret has not been
    /// rotated (no `vault.store` event newer than the incident's `last_seen_ts`
    /// exists in the audit log).
    fn active_incidents_in(
        &self,
        scan: &AuditLeakScan,
        min_confidence: f64,
    ) -> std::io::Result<Vec<LeakIncident>> {
        Ok(self
            .load_all_incidents()?
            .into_iter()
            .filter(|inc| {
                is_active_incident(
                    inc,
                    scan.now,
                    INCIDENT_WINDOW_SECS,
                    min_confidence,
                    &scan.rotation_ts,
                )
            })
            .collect())
    }

    /// The not-yet-persisted list [`Self::incident_view`] returns as
    /// `uncorrelated`, against an audit log already parsed by
    /// [`Self::scan_audit_log`]: correlate the last 24 h of
    /// `proxy.response_leak` audit events in memory and return the incidents
    /// that [`Self::run`] would persist but that are not in the incident
    /// store yet, filtered exactly like [`Self::active_incidents_in`].
    ///
    /// The proxy only appends `proxy.response_leak` audit events; incidents
    /// are persisted by an explicit, approval-gated backfill. Without this, a
    /// read-only incident query answers "no active incidents" while fresh leak
    /// events sit in the audit log. Read-only: it never writes the incident
    /// store and never prints. An incident already persisted whose hour
    /// bucket gained more events since is not reported again here.
    fn uncorrelated_incidents_in(
        &self,
        scan: &AuditLeakScan,
        min_confidence: f64,
    ) -> std::io::Result<Vec<LeakIncident>> {
        if scan.events.is_empty() {
            return Ok(Vec::new());
        }
        let existing_ids = self.load_existing_incident_ids()?;
        Ok(correlate(scan.events.clone(), scan.now)
            .into_iter()
            .filter(|inc| !existing_ids.contains(&inc.incident_id))
            .filter(|inc| {
                is_active_incident(
                    inc,
                    scan.now,
                    INCIDENT_WINDOW_SECS,
                    min_confidence,
                    &scan.rotation_ts,
                )
            })
            .collect())
    }

    /// Persisted active incidents and not-yet-persisted ones, from a single
    /// parse of the audit log. Read-only.
    pub fn incident_view(&self, min_confidence: f64) -> std::io::Result<IncidentView> {
        let scan = self.scan_audit_log()?;
        Ok(IncidentView {
            persisted: self.active_incidents_in(&scan, min_confidence)?,
            uncorrelated: self.uncorrelated_incidents_in(&scan, min_confidence)?,
            audit_log_present: scan.audit_log_present,
        })
    }

    /// Parse the audit log once, keeping only the last 24 h of
    /// `proxy.response_leak` events and each secret's latest `vault.store`
    /// time. A missing log is an empty scan.
    fn scan_audit_log(&self) -> std::io::Result<AuditLeakScan> {
        let now = now_unix();
        let mut scan = AuditLeakScan {
            now,
            ..AuditLeakScan::default()
        };
        if !self.audit_log_path.exists() {
            return Ok(scan);
        }
        #[cfg(test)]
        self.audit_log_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let file = std::fs::File::open(&self.audit_log_path)?;
        scan.audit_log_present = true;
        let reader = std::io::BufReader::new(file);
        let cutoff = now.saturating_sub(INCIDENT_WINDOW_SECS);

        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => continue,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let v: serde_json::Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let ts = v.get("ts").and_then(|t| t.as_u64());
            match v.get("op").and_then(|o| o.as_str()) {
                Some("proxy.response_leak") => {
                    let ts = ts.unwrap_or(0);
                    if ts < cutoff {
                        continue;
                    }
                    let secret_name = v.get("name").and_then(|n| n.as_str()).map(String::from);
                    // Derive a stable location label: use the `location`
                    // field if present (written by the response scrubber as a
                    // LeakEvent embedded in the JSONL context); fall back to
                    // "body".
                    let location_label = v
                        .get("location")
                        .and_then(|l| l.as_str())
                        .unwrap_or("body")
                        .to_string();
                    scan.events.push(RawLeakEvent {
                        ts,
                        secret_name,
                        location_label,
                    });
                }
                Some("vault.store") => {
                    if let (Some(name), Some(ts)) = (v.get("name").and_then(|n| n.as_str()), ts) {
                        let entry = scan.rotation_ts.entry(name.to_string()).or_insert(0);
                        if ts > *entry {
                            *entry = ts;
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(scan)
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    fn load_existing_incident_ids(&self) -> std::io::Result<std::collections::HashSet<String>> {
        let mut ids = std::collections::HashSet::new();
        let Some(bytes) = crate::fs::read_regular_file(&self.incidents_path)? else {
            return Ok(ids);
        };
        let reader = std::io::BufReader::new(bytes.as_slice());
        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => continue,
            };
            let v: serde_json::Value = match serde_json::from_str(line.trim()) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if let Some(id) = v.get("incident_id").and_then(|i| i.as_str()) {
                ids.insert(id.to_string());
            }
        }
        Ok(ids)
    }

    fn load_all_incidents(&self) -> std::io::Result<Vec<LeakIncident>> {
        let Some(bytes) = crate::fs::read_regular_file(&self.incidents_path)? else {
            return Ok(vec![]);
        };
        let reader = std::io::BufReader::new(bytes.as_slice());
        let mut incidents = Vec::new();
        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => continue,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<LeakIncident>(trimmed) {
                Ok(inc) => incidents.push(inc),
                Err(_) => continue,
            }
        }
        Ok(incidents)
    }

    fn append_incident(&self, incident: &LeakIncident) -> std::io::Result<()> {
        crate::fs::ensure_real_parent(&self.incidents_path)?;
        let before = crate::fs::read_regular_file(&self.incidents_path)?;
        let mut contents = before.clone().unwrap_or_default();
        if contents.len() > 64 * 1024 * 1024 {
            return Err(std::io::Error::other(
                "leak incident log exceeds the 64 MiB mutation limit",
            ));
        }
        let mut line = serde_json::to_vec(incident)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        line.push(b'\n');
        contents.extend_from_slice(&line);
        crate::fs::atomic_write_if_unchanged(&self.incidents_path, before.as_deref(), &contents)
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Correlation logic
// ──────────────────────────────────────────────────────────────────────────────

/// The filter `active_incidents` applies: first seen within `window_secs`,
/// at least `min_confidence`, and not cleared by a `vault.store` of the same
/// secret after the incident's last event.
fn is_active_incident(
    inc: &LeakIncident,
    now: u64,
    window_secs: u64,
    min_confidence: f64,
    rotation_ts: &HashMap<String, u64>,
) -> bool {
    if !inc.is_within_window(now, window_secs) || inc.confidence < min_confidence {
        return false;
    }
    match rotation_ts.get(&inc.secret_name) {
        Some(&rotated_at) => rotated_at <= inc.last_seen_ts,
        None => true,
    }
}

/// Group raw events into incidents.
///
/// Grouping key: `(secret_name_or_unknown, location_label, hour_bucket)`.
/// Confidence:
/// - 1 event  → 0.50
/// - 2 events → 0.65  (linear between 1 and 4)
/// - 3 events → 0.80
/// - ≥4 events in <1 h → 0.95
fn correlate(events: Vec<RawLeakEvent>, _now: u64) -> Vec<LeakIncident> {
    // Group events by (secret_name, location_label, hour_bucket).
    // hour_bucket = ts / 3600 — keeps events within the same calendar hour
    // together while naturally splitting across-hour bursts into separate
    // incidents.
    let mut groups: HashMap<(String, String, u64), Vec<RawLeakEvent>> = HashMap::new();

    for ev in events {
        let name = ev
            .secret_name
            .clone()
            .unwrap_or_else(|| "<unknown>".to_string());
        let hour = ev.ts / 3600;
        groups
            .entry((name, ev.location_label.clone(), hour))
            .or_default()
            .push(ev);
    }

    let mut incidents = Vec::new();
    for ((secret_name, location_label, hour), evs) in groups {
        let count = evs.len();
        let first_seen_ts = evs.iter().map(|e| e.ts).min().unwrap_or(0);
        let last_seen_ts = evs.iter().map(|e| e.ts).max().unwrap_or(0);

        // Determine whether all events fall within a 1-hour window.
        let within_one_hour = (last_seen_ts - first_seen_ts) < 3600;

        let confidence = if count >= 4 && within_one_hour {
            0.95
        } else if count == 1 {
            0.50
        } else {
            // Linear interpolation between 0.50 (1 event) and 0.95 (4+ events).
            // For count = 2: 0.65; count = 3: 0.80.
            0.50 + (count as f64 - 1.0) * (0.45 / 3.0)
        };

        let incident_id = compute_incident_id(&secret_name, &location_label, hour);

        let remediation = build_remediation(&secret_name);

        incidents.push(LeakIncident {
            incident_id,
            secret_name,
            location_label,
            first_seen_ts,
            last_seen_ts,
            event_count: count,
            confidence,
            remediation,
        });
    }

    // Sort for determinism in tests.
    incidents.sort_by(|a, b| {
        a.first_seen_ts
            .cmp(&b.first_seen_ts)
            .then(a.secret_name.cmp(&b.secret_name))
    });

    incidents
}

// ──────────────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────────────

fn compute_incident_id(secret_name: &str, location_label: &str, hour_bucket: u64) -> String {
    crate::digest::sha256_hex_parts(&[
        secret_name.as_bytes(),
        b"\x00",
        location_label.as_bytes(),
        b"\x00",
        &hour_bucket.to_le_bytes(),
    ])
}

fn build_remediation(secret_name: &str) -> String {
    if secret_name == "<unknown>" {
        "Rotate any recently used secrets and audit upstream API responses for credential leakage."
            .to_string()
    } else {
        format!(
            "Rotate '{}' immediately: `phantom rotate`. \
             Then check for account compromise on the associated service.",
            secret_name
        )
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Alert backends + Incident Alerter
// ──────────────────────────────────────────────────────────────────────────────

/// A single alert record persisted to `~/.phantom/leak-alerts.jsonl`.
///
/// One alert is emitted at most once per `(incident_id)` per 1-hour window,
/// preventing alert storms from repeated correlation runs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LeakAlert {
    /// The incident this alert is for (same deduplication key as `LeakIncident`).
    pub incident_id: String,
    /// Secret name that leaked. Never the value.
    pub secret_name: String,
    /// Location label (e.g. `body`, `header:Authorization`).
    pub location_label: String,
    /// Confidence score at alert time.
    pub confidence: f64,
    /// Number of contributing events.
    pub event_count: usize,
    /// Unix timestamp when this alert was emitted.
    pub alerted_at: u64,
    /// Which backends were notified (e.g. `["webhook", "slack"]`).
    pub backends_notified: Vec<String>,
    /// Human-readable remediation advice.
    pub remediation: String,
}

/// Configuration for a single alert backend, loaded from `.phantom.toml`
/// under `[[alerting.backends]]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum AlertBackendConfig {
    /// HTTP POST to a custom webhook URL.
    Webhook {
        /// The URL to POST to.
        url: String,
    },
    /// Slack incoming webhook.
    Slack {
        /// Slack webhook URL (from https://api.slack.com/apps).
        url: String,
    },
    /// PagerDuty Events API v2.
    PagerDuty {
        /// PagerDuty integration key (routing key).
        integration_key: String,
    },
}

impl AlertBackendConfig {
    /// The backend's `type` as written in `.phantom.toml`: the one label
    /// review plans, alert records and dispatch warnings all use.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Webhook { .. } => "webhook",
            Self::Slack { .. } => "slack",
            Self::PagerDuty { .. } => "pagerduty",
        }
    }
}

/// `[alerting]` section of `.phantom.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertingConfig {
    /// Whether alerting is enabled. Default: `false`.
    pub enabled: bool,
    /// Minimum confidence score to trigger an alert. Default: 0.7.
    #[serde(default = "default_min_alert_confidence")]
    pub min_confidence: f64,
    /// Alert backends to notify.
    #[serde(default)]
    pub backends: Vec<AlertBackendConfig>,
}

impl AlertingConfig {
    /// The [`AlertBackendConfig::kind`] of each configured backend, in order.
    pub fn backend_kinds(&self) -> Vec<&'static str> {
        self.backends.iter().map(AlertBackendConfig::kind).collect()
    }
}

fn default_min_alert_confidence() -> f64 {
    0.7
}

/// Explicit `Default` impl so that `AlertingConfig::default().min_confidence == 0.7`.
/// `#[derive(Default)]` would use `f64::default() == 0.0`, which disagrees with the
/// serde default used during deserialization.
impl Default for AlertingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_confidence: default_min_alert_confidence(),
            backends: Vec::new(),
        }
    }
}

/// Return the value-blind network origins an operator should review before
/// authorizing alert delivery. Webhook paths and queries can contain bearer
/// material, so only backend kind plus HTTPS origin is exposed.
pub fn alert_backend_review_origins(config: &AlertingConfig) -> std::io::Result<Vec<String>> {
    config
        .backends
        .iter()
        .map(|backend| match backend {
            AlertBackendConfig::Webhook { url } | AlertBackendConfig::Slack { url } => {
                reviewed_alert_origin(backend.kind(), url)
            }
            AlertBackendConfig::PagerDuty { .. } => {
                Ok("pagerduty:https://events.pagerduty.com".to_string())
            }
        })
        .collect()
}

fn reviewed_alert_origin(kind: &str, raw_url: &str) -> std::io::Result<String> {
    let parsed = reqwest::Url::parse(raw_url)
        .map_err(|_| std::io::Error::other("alert backend has an invalid URL"))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str().is_none()
    {
        return Err(std::io::Error::other(
            "alert destinations must be credential-free absolute HTTPS URLs",
        ));
    }
    Ok(format!("{kind}:{}", parsed.origin().ascii_serialization()))
}

/// Trait for alert dispatch — one method per backend type.
/// Implementations perform the HTTP call (or mock in tests).
pub trait AlertDispatch: Send + Sync {
    /// Send a webhook (generic HTTP POST).
    fn send_webhook(&self, url: &str, payload: &serde_json::Value) -> std::io::Result<()>;
    /// Send a Slack incoming webhook message.
    fn send_slack(&self, url: &str, payload: &serde_json::Value) -> std::io::Result<()>;
    /// Send a PagerDuty Events API v2 alert.
    fn send_pagerduty(
        &self,
        integration_key: &str,
        payload: &serde_json::Value,
    ) -> std::io::Result<()>;
}

/// Dispatcher that sends nothing, for an alerter that only reads the file.
struct NullDispatch;

impl AlertDispatch for NullDispatch {
    fn send_webhook(&self, _url: &str, _payload: &serde_json::Value) -> std::io::Result<()> {
        Ok(())
    }
    fn send_slack(&self, _url: &str, _payload: &serde_json::Value) -> std::io::Result<()> {
        Ok(())
    }
    fn send_pagerduty(
        &self,
        _integration_key: &str,
        _payload: &serde_json::Value,
    ) -> std::io::Result<()> {
        Ok(())
    }
}

/// `~/.phantom/leak-alerts.jsonl`, where alert records are persisted.
pub fn default_alerts_path() -> std::io::Result<PathBuf> {
    Ok(home_dir()?.join(".phantom").join("leak-alerts.jsonl"))
}

/// Default dispatcher that performs real HTTP POSTs using `reqwest` blocking.
pub struct HttpAlertDispatch;

impl AlertDispatch for HttpAlertDispatch {
    fn send_webhook(&self, url: &str, payload: &serde_json::Value) -> std::io::Result<()> {
        send_http_post(url, payload)
    }

    fn send_slack(&self, url: &str, payload: &serde_json::Value) -> std::io::Result<()> {
        send_http_post(url, payload)
    }

    fn send_pagerduty(
        &self,
        integration_key: &str,
        payload: &serde_json::Value,
    ) -> std::io::Result<()> {
        let url = "https://events.pagerduty.com/v2/enqueue";
        let _ = integration_key; // already embedded in payload
        send_http_post(url, payload)
    }
}

fn send_http_post(url: &str, payload: &serde_json::Value) -> std::io::Result<()> {
    use std::net::ToSocketAddrs;

    let parsed = reqwest::Url::parse(url)
        .map_err(|error| std::io::Error::other(format!("invalid alert URL: {error}")))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str().is_none()
    {
        return Err(std::io::Error::other(
            "alert destinations must be credential-free absolute HTTPS URLs",
        ));
    }
    let host = parsed.host_str().expect("checked above").to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let resolved = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|error| std::io::Error::other(format!("cannot resolve alert host: {error}")))?
        .collect::<Vec<_>>();
    if resolved.is_empty()
        || resolved
            .iter()
            .any(|address| !is_public_alert_ip(address.ip()))
    {
        return Err(std::io::Error::other(
            "alert destination resolved to a non-public address",
        ));
    }
    let pinned = resolved[0];
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve(&host, pinned)
        .build()
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    let resp = client
        .post(parsed)
        .header("Content-Type", "application/json")
        .json(payload)
        .send()
        .map_err(|_| {
            std::io::Error::other("alert request failed before a response was received")
        })?;

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        return Err(std::io::Error::other(format!(
            "HTTP {status} from alert destination"
        )));
    }
    Ok(())
}

/// Build a Slack `blocks` payload from a `LeakIncident`.
fn slack_payload(incident: &LeakIncident) -> serde_json::Value {
    let confidence_pct = (incident.confidence * 100.0).round() as u64;
    serde_json::json!({
        "text": format!(
            "[phantom] HIGH-CONFIDENCE LEAK: secret='{}' confidence={}% events={}",
            incident.secret_name, confidence_pct, incident.event_count
        ),
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": ":rotating_light: Phantom Secret Leak Detected"
                }
            },
            {
                "type": "section",
                "fields": [
                    { "type": "mrkdwn", "text": format!("*Secret:*\n`{}`", incident.secret_name) },
                    { "type": "mrkdwn", "text": format!("*Confidence:*\n{}%", confidence_pct) },
                    { "type": "mrkdwn", "text": format!("*Location:*\n{}", incident.location_label) },
                    { "type": "mrkdwn", "text": format!("*Events:*\n{}", incident.event_count) }
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!(":warning: *Remediation:* {}", incident.remediation)
                }
            }
        ]
    })
}

/// Build a PagerDuty Events API v2 `trigger` payload from a `LeakIncident`.
fn pagerduty_payload(incident: &LeakIncident, integration_key: &str) -> serde_json::Value {
    serde_json::json!({
        "routing_key": integration_key,
        "event_action": "trigger",
        "dedup_key": incident.incident_id,
        "payload": {
            "summary": format!(
                "phantom: secret '{}' leaked at '{}' (confidence={:.2})",
                incident.secret_name, incident.location_label, incident.confidence
            ),
            "severity": if incident.confidence >= 0.9 { "critical" } else { "error" },
            "source": "phantom-secrets",
            "timestamp": crate::calendar::unix_to_iso8601(incident.first_seen_ts),
            "custom_details": {
                "secret_name": incident.secret_name,
                "location_label": incident.location_label,
                "confidence": incident.confidence,
                "event_count": incident.event_count,
                "incident_id": incident.incident_id,
                "remediation": incident.remediation
            }
        }
    })
}

/// Build a generic webhook payload from a `LeakIncident`.
fn webhook_payload(incident: &LeakIncident) -> serde_json::Value {
    serde_json::json!({
        "event": "phantom.leak_incident",
        "incident_id": incident.incident_id,
        "secret_name": incident.secret_name,
        "location_label": incident.location_label,
        "confidence": incident.confidence,
        "event_count": incident.event_count,
        "first_seen_ts": incident.first_seen_ts,
        "last_seen_ts": incident.last_seen_ts,
        "remediation": incident.remediation,
        "alerted_at": now_unix()
    })
}

/// Listens to leak incidents and emits alerts to configured backends,
/// persisting alerts to `~/.phantom/leak-alerts.jsonl` with per-hour
/// deduplication so a single incident triggers at most one alert per hour.
///
/// ## Usage
///
/// ```no_run
/// use phantom_core::leak_correlation::{AlertingConfig, LeakIncidentAlerter, HttpAlertDispatch};
/// let config = AlertingConfig::default();
/// let alerter = LeakIncidentAlerter::new(config, Box::new(HttpAlertDispatch)).unwrap();
/// // alerter.process_incidents(&incidents).unwrap();
/// ```
pub struct LeakIncidentAlerter {
    config: AlertingConfig,
    alerts_path: PathBuf,
    dispatch: Box<dyn AlertDispatch>,
}

impl LeakIncidentAlerter {
    /// Create an alerter using the default `~/.phantom/leak-alerts.jsonl` path.
    pub fn new(config: AlertingConfig, dispatch: Box<dyn AlertDispatch>) -> std::io::Result<Self> {
        Ok(Self::with_path(config, default_alerts_path()?, dispatch))
    }

    /// An alerter that only reads the records at `alerts_path`
    /// ([`Self::scan_recent_alerts`]): alerting is disabled, it has no
    /// backends, and its dispatcher sends nothing.
    pub fn read_only(alerts_path: PathBuf) -> Self {
        let config = AlertingConfig {
            enabled: false,
            min_confidence: 0.0,
            backends: Vec::new(),
        };
        Self::with_path(config, alerts_path, Box::new(NullDispatch))
    }

    /// Create an alerter with a custom alerts path (used in tests).
    pub fn with_path(
        config: AlertingConfig,
        alerts_path: PathBuf,
        dispatch: Box<dyn AlertDispatch>,
    ) -> Self {
        Self {
            config,
            alerts_path,
            dispatch,
        }
    }

    /// Process a list of incidents: for each incident that meets the configured
    /// `min_confidence` and has not already been alerted in this hour window,
    /// send to all backends and persist the alert.
    ///
    /// Returns the list of newly emitted alerts.
    pub fn process_incidents(&self, incidents: &[LeakIncident]) -> std::io::Result<Vec<LeakAlert>> {
        self.process_incidents_at(incidents, now_unix())
    }

    fn process_incidents_at(
        &self,
        incidents: &[LeakIncident],
        now: u64,
    ) -> std::io::Result<Vec<LeakAlert>> {
        if !self.config.enabled || self.config.backends.is_empty() {
            return Ok(vec![]);
        }

        let alerted_ids = self.load_alerted_incident_ids_at(now)?;
        let mut new_alerts = Vec::new();

        for incident in incidents {
            if incident.confidence < self.config.min_confidence {
                continue;
            }
            // Dedup: one alert per incident_id per hour window.
            // The incident_id already encodes the hour bucket, so a single
            // check is sufficient.
            if alerted_ids.contains(&incident.incident_id) {
                continue;
            }

            let mut backends_notified = Vec::new();

            for backend in &self.config.backends {
                let backend_kind = backend.kind();
                let result = match backend {
                    AlertBackendConfig::Webhook { url } => {
                        self.dispatch.send_webhook(url, &webhook_payload(incident))
                    }
                    AlertBackendConfig::Slack { url } => {
                        self.dispatch.send_slack(url, &slack_payload(incident))
                    }
                    AlertBackendConfig::PagerDuty { integration_key } => {
                        self.dispatch.send_pagerduty(
                            integration_key,
                            &pagerduty_payload(incident, integration_key),
                        )
                    }
                };
                // Log backend errors to stderr but don't abort — other backends
                // should still be notified.
                match result {
                    Ok(()) => backends_notified.push(backend_kind.to_string()),
                    Err(e) => eprintln!(
                        "phantom WARNING: alert dispatch failed for {backend_kind} backend: {e}"
                    ),
                }
            }

            let alert = LeakAlert {
                incident_id: incident.incident_id.clone(),
                secret_name: incident.secret_name.clone(),
                location_label: incident.location_label.clone(),
                confidence: incident.confidence,
                event_count: incident.event_count,
                alerted_at: now,
                backends_notified,
                remediation: incident.remediation.clone(),
            };

            self.append_alert(&alert)?;
            new_alerts.push(alert);
        }

        Ok(new_alerts)
    }

    /// The newest `last` alerts (by `alerted_at`, then file order) in
    /// chronological order, plus the exact number of alerts in the file.
    ///
    /// Streams the file once: memory holds at most `last` alerts and one line
    /// of at most [`MAX_ALERT_LINE_BYTES`], whatever the file's size. A longer
    /// line, or one that is not an alert, is counted in `unparsable_lines`
    /// and skipped.
    pub fn scan_recent_alerts(&self, last: usize) -> std::io::Result<RecentAlerts> {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        let mut recent = RecentAlerts::default();
        let file = match crate::fs::open_regular_nofollow(&self.alerts_path) {
            Ok(Some(file)) => file,
            Ok(None) => return Ok(recent),
            Err(crate::fs::RegularOpenError::Open(error))
            | Err(crate::fs::RegularOpenError::Inspect(error)) => return Err(error),
            Err(_) => {
                return Err(std::io::Error::other(format!(
                    "refusing non-regular or symlink file target: {}",
                    self.alerts_path.display()
                )))
            }
        };
        let mut reader = std::io::BufReader::new(file);
        // Min-heap on (alerted_at, line index): the root is the oldest kept.
        let mut kept: BinaryHeap<Reverse<RankedAlert>> = BinaryHeap::new();
        let mut line = Vec::new();
        let mut index = 0usize;
        while let Some(complete) = read_bounded_line(&mut reader, &mut line, MAX_ALERT_LINE_BYTES)?
        {
            index += 1;
            if line.iter().all(u8::is_ascii_whitespace) && complete {
                continue;
            }
            let alert = complete
                .then(|| serde_json::from_slice::<LeakAlert>(&line).ok())
                .flatten();
            let Some(alert) = alert else {
                recent.unparsable_lines += 1;
                continue;
            };
            recent.total += 1;
            if last == 0 {
                continue;
            }
            let ranked = RankedAlert {
                alerted_at: alert.alerted_at,
                index,
                alert,
            };
            if kept.len() < last {
                kept.push(Reverse(ranked));
            } else if kept
                .peek()
                .is_some_and(|Reverse(oldest)| oldest.key() < ranked.key())
            {
                kept.pop();
                kept.push(Reverse(ranked));
            }
        }
        // Ascending (alerted_at, index) is chronological order for display.
        let mut ordered: Vec<RankedAlert> = kept.into_iter().map(|Reverse(r)| r).collect();
        ordered.sort_by_key(RankedAlert::key);
        recent.alerts = ordered.into_iter().map(|r| r.alert).collect();
        Ok(recent)
    }

    // ── Private ───────────────────────────────────────────────────────────────

    fn load_alerted_incident_ids_at(
        &self,
        now: u64,
    ) -> std::io::Result<std::collections::HashSet<String>> {
        let mut ids = std::collections::HashSet::new();
        let Some(bytes) = crate::fs::read_regular_file(&self.alerts_path)? else {
            return Ok(ids);
        };
        let reader = std::io::BufReader::new(bytes.as_slice());
        let hour_start = (now / 3600) * 3600;

        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => continue,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(alert) = serde_json::from_str::<LeakAlert>(trimmed) {
                // Only deduplicate within the current 1-hour window.
                if alert.alerted_at >= hour_start {
                    ids.insert(alert.incident_id);
                }
            }
        }
        Ok(ids)
    }

    fn append_alert(&self, alert: &LeakAlert) -> std::io::Result<()> {
        crate::fs::ensure_real_parent(&self.alerts_path)?;
        let before = crate::fs::read_regular_file(&self.alerts_path)?;
        let mut contents = before.clone().unwrap_or_default();
        if contents.len() > 64 * 1024 * 1024 {
            return Err(std::io::Error::other(
                "leak alert log exceeds the 64 MiB mutation limit",
            ));
        }
        let mut line = serde_json::to_vec(alert)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        line.push(b'\n');
        contents.extend_from_slice(&line);
        crate::fs::atomic_write_if_unchanged(&self.alerts_path, before.as_deref(), &contents)
    }
}

/// Longest line [`LeakIncidentAlerter::scan_recent_alerts`] parses as an
/// alert, in bytes. A real alert line is a few hundred bytes: fixed fields,
/// a secret name and a short remediation template.
pub const MAX_ALERT_LINE_BYTES: usize = 64 * 1024;

/// Result of [`LeakIncidentAlerter::scan_recent_alerts`].
#[derive(Debug, Default)]
pub struct RecentAlerts {
    /// The newest alerts kept, in chronological order.
    pub alerts: Vec<LeakAlert>,
    /// Every alert in the file, kept or not.
    pub total: usize,
    /// Non-blank lines that were not an alert (or were too long) and so were
    /// skipped.
    pub unparsable_lines: usize,
}

struct RankedAlert {
    alerted_at: u64,
    index: usize,
    alert: LeakAlert,
}

impl RankedAlert {
    fn key(&self) -> (u64, usize) {
        (self.alerted_at, self.index)
    }
}

impl PartialEq for RankedAlert {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for RankedAlert {}

impl PartialOrd for RankedAlert {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RankedAlert {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}

/// Read the next line into `line` (without its `\n` or `\r\n`), keeping at
/// most `max` bytes. `Ok(None)` at end of file; `Ok(Some(false))` when the
/// line was longer than `max` (the rest of it is consumed and dropped).
fn read_bounded_line(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Option<bool>> {
    line.clear();
    let mut complete = true;
    let mut read_any = false;
    loop {
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if buf.is_empty() {
            break;
        }
        read_any = true;
        let (chunk, used, done) = match buf.iter().position(|b| *b == b'\n') {
            Some(end) => (&buf[..end], end + 1, true),
            None => (buf, buf.len(), false),
        };
        if complete {
            if line.len() + chunk.len() <= max {
                line.extend_from_slice(chunk);
            } else {
                complete = false;
                line.clear();
            }
        }
        reader.consume(used);
        if done {
            break;
        }
    }
    if !read_any {
        return Ok(None);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(complete))
}

fn is_public_alert_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_unspecified()
                || ip.is_multicast()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                || (octets[0] == 198 && (18..=19).contains(&octets[1]))
                || octets[0] >= 240)
        }
        std::net::IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_public_alert_ip(std::net::IpAddr::V4(mapped));
            }
            let segments = ip.segments();
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0
                || (segments[0] == 0x2001 && segments[1] == 0x0db8))
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    // Mutex so concurrent test threads don't step on each other's HOME env var.
    use crate::test_support::env_lock;

    /// Write a fake audit.log with the given (ts, op, name_opt) entries.
    fn write_audit_log(path: &std::path::Path, entries: &[(u64, &str, Option<&str>)]) {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)
            .unwrap();
        for (ts, op, name_opt) in entries {
            let line = if let Some(n) = name_opt {
                format!(r#"{{"ts":{ts},"op":"{op}","name":"{n}","pid":1,"process":"phantom"}}"#)
            } else {
                format!(r#"{{"ts":{ts},"op":"{op}","pid":1,"process":"phantom"}}"#)
            };
            writeln!(f, "{}", line).unwrap();
        }
    }

    fn make_engine(tmp: &std::path::Path) -> LeakCorrelationEngine {
        let audit = tmp.join(".phantom").join("audit.log");
        let incidents = tmp.join(".phantom").join("leak-incidents.jsonl");
        LeakCorrelationEngine::with_paths(audit, incidents)
    }

    // ── Test 1: single leak detected and stored ───────────────────────────────

    #[test]
    fn single_leak_detected_and_stored() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();

        let engine = make_engine(tmp.path());
        write_audit_log(
            &engine.audit_log_path,
            &[(now - 10, "proxy.response_leak", Some("OPENAI_API_KEY"))],
        );

        let produced = engine.run().unwrap();
        assert_eq!(produced.len(), 1, "should produce one incident");
        let inc = &produced[0];
        assert_eq!(inc.secret_name, "OPENAI_API_KEY");
        assert_eq!(inc.event_count, 1);
        assert!(
            (inc.confidence - 0.5).abs() < 1e-9,
            "single event → confidence 0.5"
        );

        // Incident file must have been written.
        assert!(
            engine.incidents_path.exists(),
            "incidents file should exist"
        );

        // active_incidents should return it.
        let active = engine.incident_view(0.0).unwrap().persisted;
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].secret_name, "OPENAI_API_KEY");
    }

    // ── Test 2: >3 same-secret leaks in <1h → 0.95 confidence ────────────────

    #[test]
    fn multiple_same_secret_leaks_cluster_to_high_confidence() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        // 4 events within the same past hour bucket (never future timestamps).
        let base = (now / 3600 - 1) * 3600;
        let engine = make_engine(tmp.path());
        write_audit_log(
            &engine.audit_log_path,
            &[
                (base + 10, "proxy.response_leak", Some("STRIPE_KEY")),
                (base + 20, "proxy.response_leak", Some("STRIPE_KEY")),
                (base + 30, "proxy.response_leak", Some("STRIPE_KEY")),
                (base + 40, "proxy.response_leak", Some("STRIPE_KEY")),
            ],
        );

        let produced = engine.run().unwrap();
        assert_eq!(produced.len(), 1, "4 events → one incident");
        let inc = &produced[0];
        assert_eq!(inc.secret_name, "STRIPE_KEY");
        assert_eq!(inc.event_count, 4);
        assert!(
            (inc.confidence - 0.95).abs() < 1e-9,
            ">3 events in <1h → confidence 0.95, got {}",
            inc.confidence
        );
    }

    // ── Test 3: different secrets at different times not clustered ────────────

    #[test]
    fn different_secrets_not_clustered() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        let engine = make_engine(tmp.path());
        write_audit_log(
            &engine.audit_log_path,
            &[
                (now - 100, "proxy.response_leak", Some("KEY_A")),
                (now - 50, "proxy.response_leak", Some("KEY_B")),
            ],
        );

        let produced = engine.run().unwrap();
        // If the two events happen to land in the same hour bucket they still
        // differ by secret_name, so they must form separate incidents.
        assert_eq!(produced.len(), 2, "two different secrets → two incidents");
        let names: std::collections::HashSet<_> =
            produced.iter().map(|i| i.secret_name.as_str()).collect();
        assert!(names.contains("KEY_A"));
        assert!(names.contains("KEY_B"));
    }

    // ── Test 4: incidents older than 24 h not reported ────────────────────────

    #[test]
    fn old_incidents_not_reported_by_active_incidents() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        let engine = make_engine(tmp.path());

        // Write an incident that is 25 h old directly to the incidents file.
        let old_inc = LeakIncident {
            incident_id: "old_id".to_string(),
            secret_name: "OLD_KEY".to_string(),
            location_label: "body".to_string(),
            first_seen_ts: now - 25 * 3600,
            last_seen_ts: now - 25 * 3600,
            event_count: 1,
            confidence: 0.5,
            remediation: "rotate".to_string(),
        };
        engine.append_incident(&old_inc).unwrap();

        // Also write a recent incident.
        let recent_inc = LeakIncident {
            incident_id: "recent_id".to_string(),
            secret_name: "RECENT_KEY".to_string(),
            location_label: "body".to_string(),
            first_seen_ts: now - 3600,
            last_seen_ts: now - 3600,
            event_count: 1,
            confidence: 0.5,
            remediation: "rotate".to_string(),
        };
        engine.append_incident(&recent_inc).unwrap();

        let active = engine.incident_view(0.0).unwrap().persisted;
        assert_eq!(active.len(), 1, "only the recent incident should be active");
        assert_eq!(active[0].secret_name, "RECENT_KEY");
    }

    // ── Test 5: rotation of leaked secret clears related incidents ─────────────

    #[test]
    fn rotation_clears_related_incidents() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        let engine = make_engine(tmp.path());

        // Write a recent leak incident for SECRET_KEY.
        let inc = LeakIncident {
            incident_id: "leak_id".to_string(),
            secret_name: "SECRET_KEY".to_string(),
            location_label: "body".to_string(),
            first_seen_ts: now - 3600,
            last_seen_ts: now - 3600,
            event_count: 1,
            confidence: 0.5,
            remediation: "rotate".to_string(),
        };
        engine.append_incident(&inc).unwrap();

        // Write a vault.store event AFTER the incident (rotation happened).
        write_audit_log(
            &engine.audit_log_path,
            &[(now - 100, "vault.store", Some("SECRET_KEY"))],
        );

        let active = engine.incident_view(0.0).unwrap().persisted;
        assert!(
            active.is_empty(),
            "after rotation, incident should be cleared"
        );
    }

    // ── Uncorrelated incidents: leak events not yet persisted ────────────────

    #[test]
    fn uncorrelated_incidents_reports_unpersisted_events_without_writing() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        let engine = make_engine(tmp.path());
        // correlate() groups by calendar hour (ts / 3600). Keep both events in
        // the current hour so a run in the first 20 s of an hour does not
        // split them into two incidents (seen on Windows, run 39121243467).
        let hour_start = now - now % 3600;
        let (first, second) = if now - hour_start >= 20 {
            (now - 20, now - 10)
        } else {
            (hour_start, now)
        };
        write_audit_log(
            &engine.audit_log_path,
            &[
                (first, "proxy.response_leak", Some("OPENAI_API_KEY")),
                (second, "proxy.response_leak", Some("OPENAI_API_KEY")),
            ],
        );

        // Nothing persisted yet: the read-only query sees no incident...
        assert!(engine.incident_view(0.0).unwrap().persisted.is_empty());
        // ...but the uncorrelated view does, and writes nothing.
        let pending = engine.incident_view(0.0).unwrap().uncorrelated;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].secret_name, "OPENAI_API_KEY");
        assert_eq!(pending[0].event_count, 2);
        assert!(
            !engine.incidents_path.exists(),
            "the uncorrelated view must not persist incidents"
        );

        // The same min_confidence filter as active_incidents applies.
        assert!(engine.incident_view(0.9).unwrap().uncorrelated.is_empty());

        // After a backfill persists it, it is active and no longer pending.
        engine.run().unwrap();
        assert_eq!(engine.incident_view(0.0).unwrap().persisted.len(), 1);
        assert!(engine.incident_view(0.0).unwrap().uncorrelated.is_empty());
    }

    #[test]
    fn uncorrelated_incidents_honours_window_and_rotation_clearing() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        let engine = make_engine(tmp.path());
        write_audit_log(
            &engine.audit_log_path,
            &[
                // Older than the 24 h window: never reported.
                (now - 30 * 3600, "proxy.response_leak", Some("OLD_KEY")),
                // Leaked, then stored again afterwards: cleared.
                (now - 200, "proxy.response_leak", Some("ROTATED_KEY")),
                (now - 100, "vault.store", Some("ROTATED_KEY")),
                // Leaked after the last store: still pending.
                (now - 300, "vault.store", Some("LIVE_KEY")),
                (now - 50, "proxy.response_leak", Some("LIVE_KEY")),
            ],
        );

        let pending = engine.incident_view(0.0).unwrap().uncorrelated;
        let names: Vec<&str> = pending.iter().map(|i| i.secret_name.as_str()).collect();
        assert_eq!(names, vec!["LIVE_KEY"]);
    }

    /// A read-only incident query must parse the audit log once and give the
    /// same answer as the two separate queries.
    #[test]
    fn incident_view_parses_the_audit_log_once() {
        use std::sync::atomic::Ordering;
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        let engine = make_engine(tmp.path());
        write_audit_log(
            &engine.audit_log_path,
            &[
                (now - 7200, "proxy.response_leak", Some("SAVED_KEY")),
                (now - 30, "proxy.response_leak", Some("PENDING_KEY")),
            ],
        );
        // Persist only the first incident, as an earlier backfill would have.
        let saved = engine.run().unwrap();
        assert_eq!(saved.len(), 2);
        let pending_id = saved
            .iter()
            .find(|inc| inc.secret_name == "PENDING_KEY")
            .unwrap()
            .incident_id
            .clone();
        let kept: Vec<String> = std::fs::read_to_string(&engine.incidents_path)
            .unwrap()
            .lines()
            .filter(|line| !line.contains(&pending_id))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&engine.incidents_path, kept.concat()).unwrap();

        engine.audit_log_reads.store(0, Ordering::SeqCst);
        let view = engine.incident_view(0.0).unwrap();
        assert_eq!(
            engine.audit_log_reads.load(Ordering::SeqCst),
            1,
            "one query, one audit-log parse"
        );
        assert!(view.audit_log_present);
        assert_eq!(view.persisted, engine.incident_view(0.0).unwrap().persisted);
        assert_eq!(
            view.uncorrelated,
            engine.incident_view(0.0).unwrap().uncorrelated
        );
        let persisted: Vec<&str> = view
            .persisted
            .iter()
            .map(|i| i.secret_name.as_str())
            .collect();
        let pending: Vec<&str> = view
            .uncorrelated
            .iter()
            .map(|i| i.secret_name.as_str())
            .collect();
        assert_eq!(persisted, vec!["SAVED_KEY"]);
        assert_eq!(pending, vec!["PENDING_KEY"]);
    }

    #[test]
    fn uncorrelated_incidents_without_audit_log_is_empty() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let engine = make_engine(tmp.path());
        assert!(engine.incident_view(0.0).unwrap().uncorrelated.is_empty());
        assert!(!engine.incidents_path.exists());
    }

    // ── Deduplication: re-running does not create duplicate incidents ──────────

    #[test]
    fn deduplication_prevents_duplicate_incidents() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        let engine = make_engine(tmp.path());
        write_audit_log(
            &engine.audit_log_path,
            &[(now - 10, "proxy.response_leak", Some("DUP_KEY"))],
        );

        let first_run = engine.run().unwrap();
        assert_eq!(first_run.len(), 1);

        // Second run with the same audit log should not produce a new incident.
        let second_run = engine.run().unwrap();
        assert_eq!(second_run.len(), 0, "second run should deduplicate");

        // There should still be exactly one line in the incidents file.
        let incidents = engine.load_all_incidents().unwrap();
        assert_eq!(incidents.len(), 1);
    }

    // ── LeakIncidentAlerter tests ─────────────────────────────────────────────

    use std::sync::{Arc, Mutex};

    /// Spy dispatcher — records calls instead of making real HTTP requests.
    #[derive(Default, Clone)]
    struct SpyDispatch {
        webhook_calls: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
        slack_calls: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
        pagerduty_calls: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
    }

    impl AlertDispatch for SpyDispatch {
        fn send_webhook(&self, url: &str, payload: &serde_json::Value) -> std::io::Result<()> {
            self.webhook_calls
                .lock()
                .unwrap()
                .push((url.to_string(), payload.clone()));
            Ok(())
        }
        fn send_slack(&self, url: &str, payload: &serde_json::Value) -> std::io::Result<()> {
            self.slack_calls
                .lock()
                .unwrap()
                .push((url.to_string(), payload.clone()));
            Ok(())
        }
        fn send_pagerduty(
            &self,
            integration_key: &str,
            payload: &serde_json::Value,
        ) -> std::io::Result<()> {
            self.pagerduty_calls
                .lock()
                .unwrap()
                .push((integration_key.to_string(), payload.clone()));
            Ok(())
        }
    }

    fn make_incident(secret: &str, confidence: f64, event_count: usize) -> LeakIncident {
        let now = now_unix();
        let hour = now / 3600;
        LeakIncident {
            incident_id: compute_incident_id(secret, "body", hour),
            secret_name: secret.to_string(),
            location_label: "body".to_string(),
            first_seen_ts: now - 60,
            last_seen_ts: now,
            event_count,
            confidence,
            remediation: format!("Rotate '{secret}' immediately."),
        }
    }

    fn make_alerter_with_spy(
        tmp: &std::path::Path,
        config: AlertingConfig,
        spy: SpyDispatch,
    ) -> LeakIncidentAlerter {
        LeakIncidentAlerter::with_path(config, tmp.join("leak-alerts.jsonl"), Box::new(spy))
    }

    // Test 1: alerter disabled → no calls emitted
    #[test]
    fn alerter_disabled_emits_no_calls() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: false,
            min_confidence: 0.7,
            backends: vec![AlertBackendConfig::Webhook {
                url: "https://example.com/hook".to_string(),
            }],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy.clone());
        let inc = make_incident("STRIPE_KEY", 0.95, 4);
        let alerts = alerter.process_incidents(&[inc]).unwrap();
        assert!(alerts.is_empty());
        assert!(spy.webhook_calls.lock().unwrap().is_empty());
    }

    // Test 2: single high-confidence incident → webhook called once
    #[test]
    fn alerter_calls_webhook_for_high_confidence_incident() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![AlertBackendConfig::Webhook {
                url: "https://hooks.example.com/test".to_string(),
            }],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy.clone());
        let inc = make_incident("OPENAI_API_KEY", 0.95, 4);
        let alerts = alerter.process_incidents(&[inc]).unwrap();
        assert_eq!(alerts.len(), 1);
        let calls = spy.webhook_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "https://hooks.example.com/test");
        // Payload should contain the secret name and event type
        let payload = &calls[0].1;
        assert_eq!(payload["event"].as_str().unwrap(), "phantom.leak_incident");
        assert_eq!(payload["secret_name"].as_str().unwrap(), "OPENAI_API_KEY");
    }

    // Test 3: confidence below min_confidence → not alerted
    #[test]
    fn alerter_skips_low_confidence_incidents() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.9,
            backends: vec![AlertBackendConfig::Webhook {
                url: "https://example.com/hook".to_string(),
            }],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy.clone());
        let inc = make_incident("LOW_KEY", 0.5, 1);
        let alerts = alerter.process_incidents(&[inc]).unwrap();
        assert!(alerts.is_empty());
        assert!(spy.webhook_calls.lock().unwrap().is_empty());
    }

    // Test 4: Slack backend calls send_slack with correct payload structure
    #[test]
    fn alerter_calls_slack_backend() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![AlertBackendConfig::Slack {
                url: "https://hooks.slack.com/services/TEST".to_string(),
            }],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy.clone());
        let inc = make_incident("STRIPE_KEY", 0.95, 4);
        let alerts = alerter.process_incidents(&[inc]).unwrap();
        assert_eq!(alerts.len(), 1);
        let calls = spy.slack_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        // Slack payload should have "blocks" field
        assert!(calls[0].1.get("blocks").is_some());
        // text field should mention the secret
        let text = calls[0].1["text"].as_str().unwrap_or("");
        assert!(text.contains("STRIPE_KEY"));
    }

    // Test 5: PagerDuty backend calls send_pagerduty with correct payload
    #[test]
    fn alerter_calls_pagerduty_backend() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![AlertBackendConfig::PagerDuty {
                integration_key: "test_routing_key_abc123".to_string(),
            }],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy.clone());
        let inc = make_incident("OPENAI_API_KEY", 0.95, 4);
        let alerts = alerter.process_incidents(&[inc]).unwrap();
        assert_eq!(alerts.len(), 1);
        let calls = spy.pagerduty_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "test_routing_key_abc123");
        // PD payload should have routing_key, event_action, dedup_key
        let payload = &calls[0].1;
        assert_eq!(payload["event_action"].as_str().unwrap(), "trigger");
        assert!(payload.get("dedup_key").is_some());
        assert_eq!(
            payload["routing_key"].as_str().unwrap(),
            "test_routing_key_abc123"
        );
    }

    // Test 6: alert deduplication — same incident processed twice in same hour → only one alert,
    // and deduplication expires in the next hour window.
    #[test]
    fn alerter_deduplicates_same_incident_same_hour() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![AlertBackendConfig::Webhook {
                url: "https://example.com/hook".to_string(),
            }],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy.clone());
        let inc = make_incident("DUP_KEY", 0.95, 4);
        // Fixed timestamp within one calendar hour (never races a wall-clock hour boundary).
        let t = 1_700_000_000_u64;

        let first = alerter
            .process_incidents_at(std::slice::from_ref(&inc), t)
            .unwrap();
        assert_eq!(first.len(), 1, "first call should produce one alert");

        let second = alerter
            .process_incidents_at(std::slice::from_ref(&inc), t + 1)
            .unwrap();
        assert_eq!(
            second.len(),
            0,
            "second call in same hour should be deduplicated"
        );

        // Webhook called only once within the hour
        assert_eq!(spy.webhook_calls.lock().unwrap().len(), 1);

        // Next calendar hour window allows a new alert for the incident
        let next_hour = ((t / 3600) + 1) * 3600;
        let third = alerter.process_incidents_at(&[inc], next_hour).unwrap();
        assert_eq!(third.len(), 1, "next hour window should emit a fresh alert");
        assert_eq!(spy.webhook_calls.lock().unwrap().len(), 2);
    }

    // Test 7: alert persisted to disk
    #[test]
    fn alerter_persists_alert_to_disk() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![AlertBackendConfig::Webhook {
                url: "https://example.com/hook".to_string(),
            }],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy);
        let inc = make_incident("PERSIST_KEY", 0.95, 4);
        alerter.process_incidents(&[inc]).unwrap();

        let alerts_path = tmp.path().join("leak-alerts.jsonl");
        assert!(alerts_path.exists(), "alert file should be created");
        let content = std::fs::read_to_string(&alerts_path).unwrap();
        assert!(content.contains("PERSIST_KEY"));
        assert!(content.contains("webhook"));
    }

    // Test 9: scan_recent_alerts returns last N in chronological order
    #[test]
    fn alerter_scan_recent_alerts_limit() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.5,
            backends: vec![AlertBackendConfig::Webhook {
                url: "https://example.com/hook".to_string(),
            }],
        };
        // Write 5 alerts directly
        let alerter = make_alerter_with_spy(tmp.path(), config, SpyDispatch::default());
        let now = now_unix();
        for i in 0..5u64 {
            let alert = LeakAlert {
                incident_id: format!("inc_{i}"),
                secret_name: format!("KEY_{i}"),
                location_label: "body".to_string(),
                confidence: 0.95,
                event_count: 4,
                alerted_at: now - (4 - i) * 60, // 4..0 minutes ago
                backends_notified: vec!["webhook".to_string()],
                remediation: String::new(),
            };
            alerter.append_alert(&alert).unwrap();
        }

        let recent = alerter.scan_recent_alerts(3).unwrap().alerts;
        assert_eq!(recent.len(), 3);
        // Should be the 3 most recent (alerted_at values), in chronological order.
        assert!(recent[0].alerted_at <= recent[1].alerted_at);
        assert!(recent[1].alerted_at <= recent[2].alerted_at);
    }

    fn plain_alert(i: u64, alerted_at: u64) -> LeakAlert {
        LeakAlert {
            incident_id: format!("inc_{i}"),
            secret_name: format!("KEY_{i}"),
            location_label: "body".to_string(),
            confidence: 0.95,
            event_count: 1,
            alerted_at,
            backends_notified: vec![],
            remediation: String::new(),
        }
    }

    #[test]
    fn scan_recent_alerts_counts_every_alert_and_keeps_the_newest() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("leak-alerts.jsonl");
        let mut contents = String::new();
        // Out of order on disk; two share alerted_at 500.
        for (i, at) in [(0u64, 300u64), (1, 500), (2, 100), (3, 500), (4, 200)] {
            contents.push_str(&serde_json::to_string(&plain_alert(i, at)).unwrap());
            contents.push('\n');
        }
        contents.push_str("not an alert\n\n   \n");
        contents.push_str(&"x".repeat(MAX_ALERT_LINE_BYTES + 1));
        contents.push('\n');
        contents.push_str(&serde_json::to_string(&plain_alert(5, 400)).unwrap());
        std::fs::write(&path, contents).unwrap();
        let alerter = LeakIncidentAlerter::with_path(
            AlertingConfig::default(),
            path,
            Box::new(SpyDispatch::default()),
        );

        let recent = alerter.scan_recent_alerts(3).unwrap();
        assert_eq!(recent.total, 6);
        assert_eq!(recent.unparsable_lines, 2);
        let ids: Vec<&str> = recent
            .alerts
            .iter()
            .map(|a| a.incident_id.as_str())
            .collect();
        // Newest three, chronological; the later line wins a tie.
        assert_eq!(ids, ["inc_5", "inc_1", "inc_3"]);

        let none = alerter.scan_recent_alerts(0).unwrap();
        assert_eq!(none.total, 6);
        assert!(none.alerts.is_empty());

        let all = alerter.scan_recent_alerts(usize::MAX).unwrap();
        assert_eq!(all.alerts.len(), 6);
        assert_eq!(alerter.scan_recent_alerts(2).unwrap().alerts.len(), 2);
    }

    #[test]
    fn bounded_line_reader_drops_long_lines_and_strips_endings() {
        let data = b"abc\r\ntoolong\nok";
        let mut reader = std::io::BufReader::with_capacity(2, &data[..]);
        let mut line = Vec::new();
        assert_eq!(
            read_bounded_line(&mut reader, &mut line, 4).unwrap(),
            Some(true)
        );
        assert_eq!(line, b"abc");
        assert_eq!(
            read_bounded_line(&mut reader, &mut line, 4).unwrap(),
            Some(false)
        );
        assert!(line.is_empty());
        assert_eq!(
            read_bounded_line(&mut reader, &mut line, 4).unwrap(),
            Some(true)
        );
        assert_eq!(line, b"ok");
        assert_eq!(read_bounded_line(&mut reader, &mut line, 4).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn scan_recent_alerts_refuses_a_symlink() {
        let tmp = tempdir().unwrap();
        let target = tmp.path().join("target.jsonl");
        std::fs::write(&target, "").unwrap();
        let link = tmp.path().join("leak-alerts.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let alerter = LeakIncidentAlerter::with_path(
            AlertingConfig::default(),
            link,
            Box::new(SpyDispatch::default()),
        );
        assert!(alerter.scan_recent_alerts(10).is_err());
    }

    /// The read-only alerter lists what is on disk and can never notify or
    /// record: the CLI and MCP alert listings both read through it.
    #[test]
    fn read_only_alerter_lists_records_and_emits_nothing() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("leak-alerts.jsonl");
        let before = format!("{}\n", serde_json::to_string(&plain_alert(7, 100)).unwrap());
        std::fs::write(&path, &before).unwrap();
        let alerter = LeakIncidentAlerter::read_only(path.clone());

        let recent = alerter.scan_recent_alerts(10).unwrap();
        assert_eq!(recent.total, 1);
        assert_eq!(recent.alerts[0].incident_id, "inc_7");

        let emitted = alerter
            .process_incidents(&[make_incident("API_KEY", 1.0, 9)])
            .unwrap();
        assert!(emitted.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    /// `kind` is the `type` tag `.phantom.toml` uses, so review plans and
    /// alert records name a backend the way the config does.
    #[test]
    fn backend_kinds_are_the_config_type_tags() {
        let config = AlertingConfig {
            backends: vec![
                AlertBackendConfig::Webhook {
                    url: "https://example.com/hook".to_string(),
                },
                AlertBackendConfig::Slack {
                    url: "https://hooks.slack.com/services/X".to_string(),
                },
                AlertBackendConfig::PagerDuty {
                    integration_key: "routing".to_string(),
                },
            ],
            ..AlertingConfig::default()
        };

        assert_eq!(config.backend_kinds(), ["webhook", "slack", "pagerduty"]);
        for backend in &config.backends {
            let tag = serde_json::to_value(backend).unwrap()["type"].clone();
            assert_eq!(tag, backend.kind());
        }
        assert_eq!(
            alert_backend_review_origins(&config).unwrap(),
            [
                "webhook:https://example.com",
                "slack:https://hooks.slack.com",
                "pagerduty:https://events.pagerduty.com"
            ]
        );
    }

    // Test 10: multiple backends called for same incident
    #[test]
    fn alerter_notifies_all_backends() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![
                AlertBackendConfig::Webhook {
                    url: "https://example.com/hook".to_string(),
                },
                AlertBackendConfig::Slack {
                    url: "https://hooks.slack.com/services/X".to_string(),
                },
                AlertBackendConfig::PagerDuty {
                    integration_key: "pd_key_xyz".to_string(),
                },
            ],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy.clone());
        let inc = make_incident("MULTI_KEY", 0.95, 4);
        let alerts = alerter.process_incidents(&[inc]).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].backends_notified.len(), 3);
        assert!(alerts[0].backends_notified.contains(&"webhook".to_string()));
        assert!(alerts[0].backends_notified.contains(&"slack".to_string()));
        assert!(alerts[0]
            .backends_notified
            .contains(&"pagerduty".to_string()));
        assert_eq!(spy.webhook_calls.lock().unwrap().len(), 1);
        assert_eq!(spy.slack_calls.lock().unwrap().len(), 1);
        assert_eq!(spy.pagerduty_calls.lock().unwrap().len(), 1);
    }

    // Test 11: integration test — 4 proxy leaks → correlate → alert → slack called once with 0.95
    #[test]
    fn integration_four_leaks_trigger_one_slack_alert_at_0_95() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        let base = (now / 3600 - 1) * 3600;

        // Write 4 proxy leak events to audit log
        let engine = make_engine(tmp.path());
        write_audit_log(
            &engine.audit_log_path,
            &[
                (base + 5, "proxy.response_leak", Some("INTEGRATION_KEY")),
                (base + 10, "proxy.response_leak", Some("INTEGRATION_KEY")),
                (base + 15, "proxy.response_leak", Some("INTEGRATION_KEY")),
                (base + 20, "proxy.response_leak", Some("INTEGRATION_KEY")),
            ],
        );

        // Correlate incidents
        let incidents = engine.run().unwrap();
        assert_eq!(incidents.len(), 1);
        assert!(
            (incidents[0].confidence - 0.95).abs() < 1e-9,
            "4 events in <1h → confidence 0.95, got {}",
            incidents[0].confidence
        );

        // Alert via Slack
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![AlertBackendConfig::Slack {
                url: "https://hooks.slack.com/services/INTEGRATION".to_string(),
            }],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy.clone());
        let alerts = alerter.process_incidents(&incidents).unwrap();
        assert_eq!(alerts.len(), 1, "should emit exactly one alert");

        let slack_calls = spy.slack_calls.lock().unwrap();
        assert_eq!(slack_calls.len(), 1, "Slack called exactly once");
        let text = slack_calls[0].1["text"].as_str().unwrap_or("");
        assert!(
            text.contains("INTEGRATION_KEY"),
            "Slack message should mention the secret"
        );
        assert!(
            text.contains("95"),
            "Slack message should mention 95% confidence"
        );

        // Verify alert persisted
        let all_alerts = alerter.scan_recent_alerts(10).unwrap().alerts;
        assert_eq!(all_alerts.len(), 1);
        assert_eq!(all_alerts[0].secret_name, "INTEGRATION_KEY");
        assert!((all_alerts[0].confidence - 0.95).abs() < 1e-9);
    }

    // Test 12: webhook payload structure
    #[test]
    fn webhook_payload_has_required_fields() {
        let _g = env_lock();
        let inc = make_incident("WH_KEY", 0.95, 4);
        let payload = webhook_payload(&inc);
        assert_eq!(payload["event"].as_str().unwrap(), "phantom.leak_incident");
        assert_eq!(payload["secret_name"].as_str().unwrap(), "WH_KEY");
        assert!(payload.get("incident_id").is_some());
        assert!(payload.get("confidence").is_some());
        assert!(payload.get("event_count").is_some());
        assert!(payload.get("alerted_at").is_some());
    }

    // Test 13: Slack payload has blocks + text fields
    #[test]
    fn slack_payload_has_blocks_and_text() {
        let _g = env_lock();
        let inc = make_incident("SLACK_KEY", 0.95, 4);
        let payload = slack_payload(&inc);
        assert!(payload.get("text").is_some());
        assert!(payload.get("blocks").is_some());
        let text = payload["text"].as_str().unwrap();
        assert!(text.contains("SLACK_KEY"));
    }

    // Test 14: PagerDuty payload severity critical for confidence >= 0.9
    #[test]
    fn pagerduty_payload_critical_severity_high_confidence() {
        let _g = env_lock();
        let inc = make_incident("PD_KEY", 0.95, 4);
        let payload = pagerduty_payload(&inc, "key123");
        let severity = payload["payload"]["severity"].as_str().unwrap();
        assert_eq!(severity, "critical");
    }

    // Test 15: PagerDuty payload severity error for confidence < 0.9
    #[test]
    fn pagerduty_payload_error_severity_moderate_confidence() {
        let _g = env_lock();
        let inc = make_incident("PD_KEY2", 0.75, 2);
        let payload = pagerduty_payload(&inc, "key456");
        let severity = payload["payload"]["severity"].as_str().unwrap();
        assert_eq!(severity, "error");
    }

    // Test 16: AlertingConfig default is disabled + 0.7 min_confidence
    #[test]
    fn alerting_config_default_is_disabled() {
        let config = AlertingConfig::default();
        assert!(!config.enabled);
        assert!((config.min_confidence - 0.7).abs() < 1e-9);
        assert!(config.backends.is_empty());
    }

    // Test 17: process_incidents with no backends → no alerts even if enabled
    #[test]
    fn alerter_no_backends_emits_no_alerts() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, SpyDispatch::default());
        let inc = make_incident("NO_BACKEND_KEY", 0.95, 4);
        let alerts = alerter.process_incidents(&[inc]).unwrap();
        assert!(alerts.is_empty());
    }

    // Test 20: backends_notified reflects which backends succeeded
    #[test]
    fn alert_records_notified_backends() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let spy = SpyDispatch::default();
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![
                AlertBackendConfig::Webhook {
                    url: "https://example.com/wh".to_string(),
                },
                AlertBackendConfig::Slack {
                    url: "https://hooks.slack.com/X".to_string(),
                },
            ],
        };
        let alerter = make_alerter_with_spy(tmp.path(), config, spy);
        let inc = make_incident("BN_KEY", 0.95, 4);
        let alerts = alerter.process_incidents(&[inc]).unwrap();
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].backends_notified.contains(&"webhook".to_string()));
        assert!(alerts[0].backends_notified.contains(&"slack".to_string()));
    }

    // ── min_confidence filter works ───────────────────────────────────────────

    #[test]
    fn active_incidents_min_confidence_filter() {
        let _g = env_lock();
        let tmp = tempdir().unwrap();
        let now = now_unix();
        let engine = make_engine(tmp.path());

        engine
            .append_incident(&LeakIncident {
                incident_id: "low_id".to_string(),
                secret_name: "LOW_KEY".to_string(),
                location_label: "body".to_string(),
                first_seen_ts: now - 100,
                last_seen_ts: now - 100,
                event_count: 1,
                confidence: 0.5,
                remediation: String::new(),
            })
            .unwrap();
        engine
            .append_incident(&LeakIncident {
                incident_id: "high_id".to_string(),
                secret_name: "HIGH_KEY".to_string(),
                location_label: "body".to_string(),
                first_seen_ts: now - 100,
                last_seen_ts: now - 100,
                event_count: 4,
                confidence: 0.95,
                remediation: String::new(),
            })
            .unwrap();

        let filtered = engine.incident_view(0.7).unwrap().persisted;
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].secret_name, "HIGH_KEY");
    }

    #[cfg(unix)]
    #[test]
    fn incident_and_alert_writes_refuse_symlink_destinations() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, b"owner-data").unwrap();
        let incident_path = tmp.path().join("incidents.jsonl");
        let alert_path = tmp.path().join("alerts.jsonl");
        symlink(&victim, &incident_path).unwrap();
        symlink(&victim, &alert_path).unwrap();
        let engine = LeakCorrelationEngine::with_paths(tmp.path().join("audit.log"), incident_path);
        let incident = make_incident("SAFE_KEY", 0.95, 4);
        let alerter = LeakIncidentAlerter::with_path(
            AlertingConfig::default(),
            alert_path,
            Box::new(SpyDispatch::default()),
        );
        let alert = LeakAlert {
            incident_id: incident.incident_id.clone(),
            secret_name: incident.secret_name.clone(),
            location_label: incident.location_label.clone(),
            confidence: incident.confidence,
            event_count: incident.event_count,
            alerted_at: now_unix(),
            backends_notified: vec![],
            remediation: incident.remediation.clone(),
        };

        assert!(engine.append_incident(&incident).is_err());
        assert!(alerter.append_alert(&alert).is_err());
        assert_eq!(std::fs::read(victim).unwrap(), b"owner-data");
    }

    #[test]
    fn alert_destination_ip_policy_rejects_local_and_reserved_networks() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        assert!(!is_public_alert_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_public_alert_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_public_alert_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(!is_public_alert_ip(IpAddr::V4(Ipv4Addr::new(
            100, 64, 0, 1
        ))));
        assert!(!is_public_alert_ip(IpAddr::V4(Ipv4Addr::new(
            198, 18, 0, 1
        ))));
        assert!(!is_public_alert_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_public_alert_ip(IpAddr::V6("fc00::1".parse().unwrap())));
        assert!(!is_public_alert_ip(IpAddr::V6(
            "::ffff:127.0.0.1".parse().unwrap()
        )));
        assert!(is_public_alert_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(is_public_alert_ip(IpAddr::V6(
            "2606:4700:4700::1111".parse().unwrap()
        )));
    }

    #[test]
    fn alert_review_origins_hide_webhook_paths_queries_and_keys() {
        let config = AlertingConfig {
            enabled: true,
            min_confidence: 0.7,
            backends: vec![
                AlertBackendConfig::Webhook {
                    url: "https://alerts.example:8443/private/bearer?token=secret".to_string(),
                },
                AlertBackendConfig::Slack {
                    url: "https://hooks.slack.com/services/T/B/secret".to_string(),
                },
                AlertBackendConfig::PagerDuty {
                    integration_key: "pager-secret".to_string(),
                },
            ],
        };

        let origins = alert_backend_review_origins(&config).unwrap();

        assert_eq!(
            origins,
            vec![
                "webhook:https://alerts.example:8443",
                "slack:https://hooks.slack.com",
                "pagerduty:https://events.pagerduty.com",
            ]
        );
        let rendered = format!("{origins:?}");
        assert!(!rendered.contains("private"));
        assert!(!rendered.contains("secret"));
    }

    #[test]
    fn alert_review_origins_reject_credentialed_or_non_https_urls() {
        for url in [
            "http://example.com/hook",
            "https://user:pass@example.com/hook",
        ] {
            let config = AlertingConfig {
                enabled: true,
                min_confidence: 0.7,
                backends: vec![AlertBackendConfig::Webhook {
                    url: url.to_string(),
                }],
            };
            assert!(alert_backend_review_origins(&config).is_err());
        }
    }
}
