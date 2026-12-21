use phantom_core::clock::now_unix;
use std::collections::HashMap;
use std::sync::Arc;
use zeroize::Zeroize;

use phantom_core::audit::{LeakEvent, LeakLocation, LeakSeverity};
use phantom_core::redact::response::FORMAT_SPECS;

use crate::response_scrubber::ResponseScrubber;

/// A secret-bearing string whose owned allocation is erased before release.
/// Deliberately does not implement `Debug` or `Display`.
#[derive(Clone)]
struct SecretValue {
    value: String,
}

impl SecretValue {
    fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
        }
    }

    fn as_str(&self) -> &str {
        &self.value
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// ResponseLeakAnalyzer
// ──────────────────────────────────────────────────────────────────────────────

/// Analyzes upstream API responses for real secrets that escaped scrubbing.
///
/// Two detection modes are applied together:
/// 1. **Vault-value match**: compares response content against every real secret
///    in the active injection map. Any hit is HIGH severity and names the key.
/// 2. **Format-pattern match**: scans the shared response-credential byte grammars.
///    Hits that are NOT in the vault injection map are MEDIUM severity (the
///    response may contain credentials that aren't under Phantom management).
///
/// Detected leaks are replaced with `[REDACTED:<pattern>]` in the returned
/// bytes, and [`LeakEvent`]s are returned for the caller to emit / log.
#[derive(Clone)]
pub struct ResponseLeakAnalyzer {
    /// real_secret_value -> secret_key_name (from vault injection map).
    vault_values: Vec<(SecretValue, String)>,
    /// Prefilter for partial-run matching: one bit per hashed
    /// [`PARTIAL_MIN_RUN`]-byte window of every token-like managed value.
    /// Holds hash bits only, never window plaintext; every bitset hit is
    /// verified against the value itself before anything is redacted.
    partial_filter: Option<Box<[u64]>>,
    /// Eligible partial-window start offsets of each `vault_values` entry,
    /// in the same order. Offsets only, derived once so a prefilter hit does
    /// not re-scan every value to find its windows again.
    partial_starts: Box<[std::ops::Range<usize>]>,
    /// Bytes that occur in some eligible partial window (a byte set, never
    /// an ordered fragment of any value). A response window
    /// holding any other byte cannot match, so the scan hashes only windows
    /// inside runs of these bytes (ordinary text and JSON punctuation break
    /// runs constantly).
    window_bytes: Box<[bool; 256]>,
    /// Bytes that can begin a managed value or an unmanaged credential
    /// prefix. A streamed byte outside this set, with nothing pending, cannot
    /// start a match, so it is forwarded without running the matchers.
    candidate_starts: Box<[bool; 256]>,
    /// Bitset over `(first << 8) | second` of the two-byte openings of every
    /// managed value and credential prefix. A candidate byte followed by a
    /// pair outside this set cannot begin or extend any match, which settles
    /// most `s` and `e` bytes in ordinary text without the matchers.
    pair_starts: Box<[u64; 1024]>,
}

impl ResponseLeakAnalyzer {
    /// Build an analyzer from the same `token→secret` mapping used by [`Interceptor`].
    /// `named_mappings` maps secret_key_name → real_secret_value.
    pub fn new(named_mappings: &HashMap<String, String>) -> Self {
        // Invert: value → name
        let vault_values = named_mappings
            .iter()
            .map(|(name, value)| (SecretValue::new(value.clone()), name.clone()))
            .collect();
        Self::with_partial_filter(vault_values)
    }

    /// Build from a token→secret mapping (same shape as Interceptor::new).
    /// The "name" reported in leak events will be the phantom token string since
    /// the named mapping isn't available in this form. Prefer [`new`] with named
    /// mappings for human-readable key names.
    pub fn from_token_map(token_to_secret: &HashMap<String, String>) -> Self {
        // Keys are phantom tokens: invert to secret→token. The one owned
        // analyzer copy of each value is zeroized on drop.
        let vault_values = token_to_secret
            .iter()
            .map(|(token, secret)| (SecretValue::new(secret.as_str()), token.clone()))
            .collect();
        Self::with_partial_filter(vault_values)
    }

    /// This analyzer plus one more managed `value`, reported as `name`.
    pub(crate) fn with_value(&self, name: &str, value: &str) -> Self {
        let mut vault_values = self.vault_values.clone();
        vault_values.push((SecretValue::new(value), name.to_string()));
        Self::with_partial_filter(vault_values)
    }

    fn with_partial_filter(vault_values: Vec<(SecretValue, String)>) -> Self {
        let partial_starts: Box<[_]> = vault_values
            .iter()
            .map(|(value, _)| partial_window_starts(value.as_str().as_bytes()))
            .collect();
        let mut bits = vec![0u64; PARTIAL_FILTER_WORDS];
        let mut window_bytes = Box::new([false; 256]);
        let mut any = false;
        for ((value, _), starts) in vault_values.iter().zip(&partial_starts) {
            let value = value.as_str().as_bytes();
            for start in starts.clone() {
                let window = &value[start..start + PARTIAL_MIN_RUN];
                let bit = window_bit(window);
                bits[bit / 64] |= 1 << (bit % 64);
                for &byte in window {
                    window_bytes[byte as usize] = true;
                }
                any = true;
            }
        }
        let mut candidate_starts = Box::new([false; 256]);
        for spec in FORMAT_SPECS {
            candidate_starts[spec.prefix[0] as usize] = true;
        }
        for (value, _) in &vault_values {
            if let Some(&first) = value.as_str().as_bytes().first() {
                candidate_starts[first as usize] = true;
            }
        }
        let mut pair_starts = Box::new([0u64; 1024]);
        let mut set_pair = |first: u8, second: u8| {
            let bit = (usize::from(first) << 8) | usize::from(second);
            pair_starts[bit / 64] |= 1 << (bit % 64);
        };
        for spec in FORMAT_SPECS {
            // Every spec prefix is at least two bytes (pinned by a test).
            set_pair(spec.prefix[0], spec.prefix[1]);
        }
        for (value, _) in &vault_values {
            match value.as_str().as_bytes() {
                [] => {}
                // A one-byte value has no second byte to test: allow any.
                [first] => (0..=u8::MAX).for_each(|second| set_pair(*first, second)),
                [first, second, ..] => set_pair(*first, *second),
            }
        }
        Self {
            vault_values,
            partial_filter: any.then(|| bits.into_boxed_slice()),
            partial_starts,
            window_bytes,
            candidate_starts,
            pair_starts,
        }
    }

    /// Whether `byte` can begin a managed value or unmanaged credential prefix.
    pub(crate) fn can_start_candidate(&self, byte: u8) -> bool {
        self.candidate_starts[byte as usize]
    }

    /// Whether `first` followed by `second` can begin or extend a managed
    /// value or unmanaged credential prefix. `false` means `first` is plain
    /// output when `second` is the next byte.
    pub(crate) fn can_start_pair(&self, first: u8, second: u8) -> bool {
        let bit = (usize::from(first) << 8) | usize::from(second);
        self.pair_starts[bit / 64] & (1 << (bit % 64)) != 0
    }

    /// Whether any managed value is eligible for partial-run redaction.
    pub(crate) fn has_partial_matching(&self) -> bool {
        self.partial_filter.is_some()
    }

    /// Name reported for the managed value at `index`.
    pub(crate) fn vault_name(&self, index: usize) -> &str {
        self.vault_values[index].1.as_str()
    }

    /// Maximal runs in `input` made of [`PARTIAL_MIN_RUN`]-byte windows that
    /// also occur in a token-like managed value, outside its public prefix.
    /// Returns `(start, end, value_index)` sorted, non-overlapping.
    pub(crate) fn partial_runs(&self, input: &[u8]) -> Vec<(usize, usize, usize)> {
        let Some(filter) = self.partial_filter.as_deref() else {
            return Vec::new();
        };
        if input.len() < PARTIAL_MIN_RUN {
            return Vec::new();
        }
        let member = |byte: u8| self.window_bytes[byte as usize];
        let mut runs: Vec<(usize, usize, usize)> = Vec::new();
        // Every PARTIAL_MIN_RUN-byte window covers exactly one sampled
        // position `PARTIAL_MIN_RUN - 1 + k * PARTIAL_MIN_RUN`, and a window
        // can match only if all its bytes are members. So test one byte in
        // PARTIAL_MIN_RUN, and examine the surrounding run of members only
        // when that sample is one.
        let mut scanned_to = 0;
        for sample in (PARTIAL_MIN_RUN - 1..input.len()).step_by(PARTIAL_MIN_RUN) {
            if sample < scanned_to || !member(input[sample]) {
                continue;
            }
            // The previous sample was not a member or its run ended before
            // this one, so this walks back fewer than PARTIAL_MIN_RUN bytes.
            let mut run_start = sample;
            while run_start > scanned_to && member(input[run_start - 1]) {
                run_start -= 1;
            }
            let mut run_end = sample + 1;
            while run_end < input.len() && member(input[run_end]) {
                run_end += 1;
            }
            scanned_to = run_end;
            if run_end - run_start < PARTIAL_MIN_RUN {
                continue;
            }
            for start in run_start..=run_end - PARTIAL_MIN_RUN {
                let end = start + PARTIAL_MIN_RUN;
                let window = &input[start..end];
                let bit = window_bit(window);
                if filter[bit / 64] & (1 << (bit % 64)) == 0 {
                    continue;
                }
                if let Some(index) = self.verify_partial_window(window) {
                    match runs.last_mut() {
                        Some(last) if start <= last.1 => last.1 = last.1.max(end),
                        _ => runs.push((start, end, index)),
                    }
                }
            }
        }
        runs
    }

    /// Where a stream may stop emitting: the start of the shortest trailing
    /// suffix (under [`PARTIAL_MIN_RUN`] bytes) that is a prefix of some
    /// eligible window, or `input.len()` when none is. Only such a suffix can
    /// still become a run once more bytes arrive; every earlier unfinished
    /// window already disagrees with every value, so holding nothing else
    /// keeps streams prompt.
    pub(crate) fn partial_hold_start(&self, input: &[u8]) -> usize {
        if self.partial_filter.is_none() {
            return input.len();
        }
        let from = input.len().saturating_sub(PARTIAL_MIN_RUN - 1);
        (from..input.len())
            .find(|&j| {
                let suffix = &input[j..];
                (0..self.vault_values.len())
                    .any(|index| self.eligible_windows(index).any(|w| w.starts_with(suffix)))
            })
            .unwrap_or(input.len())
    }

    fn verify_partial_window(&self, window: &[u8]) -> Option<usize> {
        (0..self.vault_values.len())
            .position(|index| self.eligible_windows(index).any(|w| w == window))
    }

    /// The [`PARTIAL_MIN_RUN`]-byte windows of value `index` that partial
    /// matching may redact.
    fn eligible_windows(&self, index: usize) -> impl Iterator<Item = &[u8]> {
        let value = self.vault_values[index].0.as_str().as_bytes();
        self.partial_starts[index]
            .clone()
            .map(move |start| &value[start..start + PARTIAL_MIN_RUN])
    }

    /// Replace every partial run in `input` with a vault-secret marker, one
    /// event per managed value. For `str` callers, runs are widened to char
    /// boundaries so the result stays valid UTF-8.
    fn redact_partial_runs(
        &self,
        input: &[u8],
        char_boundary: Option<&str>,
        location: &LeakLocation,
        events: &mut Vec<LeakEvent>,
    ) -> Option<Vec<u8>> {
        let runs = self.partial_runs(input);
        if runs.is_empty() {
            return None;
        }
        let marker = format!("[REDACTED:{}]", format_pattern_label(""));
        let mut output = Vec::with_capacity(input.len());
        let mut cursor = 0;
        let now = now_unix();
        for (mut start, mut end, index) in runs {
            if let Some(text) = char_boundary {
                while start > 0 && !text.is_char_boundary(start) {
                    start -= 1;
                }
                while end < text.len() && !text.is_char_boundary(end) {
                    end += 1;
                }
            }
            start = start.max(cursor);
            if end <= start {
                continue;
            }
            output.extend_from_slice(&input[cursor..start]);
            output.extend_from_slice(marker.as_bytes());
            cursor = end;
            let name = self.vault_name(index).to_string();
            if let Some(event) = events.iter_mut().find(|e| {
                e.pattern == "vault-secret" && e.secret_name.as_deref() == Some(name.as_str())
            }) {
                event.match_count += 1;
            } else {
                events.push(LeakEvent {
                    ts: now,
                    location: location.clone(),
                    severity: LeakSeverity::High,
                    secret_name: Some(name),
                    pattern: format_pattern_label(""),
                    match_count: 1,
                });
            }
        }
        output.extend_from_slice(&input[cursor..]);
        Some(output)
    }

    /// Analyze `body` bytes for leaked secrets. Returns (scrubbed_body, events).
    ///
    /// All detected leaks are replaced with `[REDACTED:<pattern>]`. A [`LeakEvent`]
    /// is emitted for each distinct (pattern × location) combination found.
    pub fn analyze_body(&self, body: &[u8]) -> (Vec<u8>, Vec<LeakEvent>) {
        let Ok(text) = std::str::from_utf8(body) else {
            // Non-UTF-8 body: run byte-level vault check only.
            let (scrubbed, events) = self.scan_bytes_vault_only(body, LeakLocation::Body);
            return (scrubbed, events);
        };
        let (scrubbed_text, events) = self.scan_str(text, LeakLocation::Body);
        (scrubbed_text.into_bytes(), events)
    }

    /// Analyze a single response header value for leaked secrets.
    /// Returns (scrubbed_value, events).
    pub fn analyze_header(&self, header_name: &str, value: &str) -> (String, Vec<LeakEvent>) {
        self.scan_str(value, LeakLocation::Header(header_name.to_string()))
    }

    /// Return the name of an exact managed value represented by `candidate`.
    ///
    /// Streaming response scrubbing uses this byte-oriented view so it can
    /// protect non-UTF-8 responses without copying secret values into a second
    /// long-lived matcher.
    pub(crate) fn managed_exact_name(&self, candidate: &[u8]) -> Option<&str> {
        self.vault_values.iter().find_map(|(value, name)| {
            (value.as_str().as_bytes() == candidate).then_some(name.as_str())
        })
    }

    /// Whether `candidate` is a strict prefix of any managed value.
    pub(crate) fn is_managed_prefix(&self, candidate: &[u8]) -> bool {
        !candidate.is_empty()
            && self.vault_values.iter().any(|(value, _)| {
                let value = value.as_str().as_bytes();
                value.len() > candidate.len() && value.starts_with(candidate)
            })
    }

    /// Return the longest managed value that is a prefix of `candidate`.
    pub(crate) fn managed_prefix_match(&self, candidate: &[u8]) -> Option<(usize, &str)> {
        self.vault_values
            .iter()
            .filter_map(|(value, name)| {
                let value = value.as_str().as_bytes();
                (!value.is_empty() && candidate.starts_with(value))
                    .then_some((value.len(), name.as_str()))
            })
            .max_by_key(|(len, _)| *len)
    }

    pub(crate) fn max_managed_value_len(&self) -> usize {
        self.vault_values
            .iter()
            .map(|(value, _)| value.as_str().len())
            .max()
            .unwrap_or(0)
    }

    // ── Internal ──────────────────────────────────────────────────────────────

    /// Core scanner: vault-value match (HIGH) then format-pattern match (MEDIUM).
    fn scan_str(&self, input: &str, location: LeakLocation) -> (String, Vec<LeakEvent>) {
        let mut result = input.to_string();
        let mut events: Vec<LeakEvent> = Vec::new();
        let now = now_unix();

        // 1. Vault-value match (highest priority — confirmed live credential).
        for (secret_val, secret_name) in &self.vault_values {
            let secret_val = secret_val.as_str();
            if secret_val.is_empty() {
                continue;
            }
            let count = count_occurrences(result.as_bytes(), secret_val.as_bytes());
            if count > 0 {
                // Determine a sensible pattern label from the value prefix.
                let pattern = format_pattern_label(secret_val);
                let next = result.replace(secret_val, &format!("[REDACTED:{}]", pattern));
                result.zeroize();
                result = next;
                events.push(LeakEvent {
                    ts: now,
                    location: location.clone(),
                    severity: LeakSeverity::High,
                    secret_name: Some(secret_name.clone()),
                    pattern,
                    match_count: count,
                });
            }
        }

        // 1b. Partial runs of a managed value (a vendor echoing part of the
        //     key). Exact matches above are already replaced.
        if let Some(next) = self.redact_partial_runs(
            result.as_bytes(),
            Some(result.as_str()),
            &location,
            &mut events,
        ) {
            // Runs are widened to char boundaries, so this cannot fail; keep
            // the original on the impossible path rather than panic.
            if let Ok(next) = String::from_utf8(next) {
                result.zeroize();
                result = next;
            }
        }

        // 2. Format-pattern match (catches secrets not yet in vault injection map).
        for spec in FORMAT_SPECS {
            let label = spec.label;
            // Count remaining matches (after vault replacements above).
            let matches = spec.match_ranges(result.as_bytes());
            if matches.is_empty() {
                continue;
            }
            let count = matches.len();
            // Check whether any of the remaining matches are vault values
            // (they would already have been replaced in step 1; if they're still
            // here they're unrecognised format-only hits → MEDIUM severity).
            let is_vault_confirmed = matches.iter().any(|m| {
                self.vault_values
                    .iter()
                    .any(|(secret, _)| secret.as_str() == &result[m.clone()])
            });
            let severity = if is_vault_confirmed {
                LeakSeverity::High
            } else {
                LeakSeverity::Medium
            };
            // Replace with [REDACTED:<label>].
            let replacement = format!("[REDACTED:{}]", label);
            let mut scrubbed = String::with_capacity(result.len());
            let mut cursor = 0;
            for range in matches {
                // The shared grammar matches ASCII bytes only, so these ranges
                // always lie on UTF-8 boundaries in this string input.
                scrubbed.push_str(&result[cursor..range.start]);
                scrubbed.push_str(&replacement);
                cursor = range.end;
            }
            scrubbed.push_str(&result[cursor..]);
            if scrubbed != result {
                result.zeroize();
                result = scrubbed;
                // Avoid duplicate events if vault-match already fired for this pattern.
                let already_reported = events.iter().any(|e| e.pattern == label);
                if !already_reported {
                    events.push(LeakEvent {
                        ts: now,
                        location: location.clone(),
                        severity,
                        secret_name: None,
                        pattern: label.to_string(),
                        match_count: count,
                    });
                }
            }
        }

        (result, events)
    }

    /// Byte-level vault-only check for non-UTF-8 bodies.
    fn scan_bytes_vault_only(
        &self,
        input: &[u8],
        location: LeakLocation,
    ) -> (Vec<u8>, Vec<LeakEvent>) {
        let mut result = input.to_vec();
        let mut events = Vec::new();
        let now = now_unix();

        for (secret_val, secret_name) in &self.vault_values {
            let secret_val = secret_val.as_str();
            if secret_val.is_empty() {
                continue;
            }
            let needle = secret_val.as_bytes();
            let count = count_occurrences(&result, needle);
            if count > 0 {
                let pattern = format_pattern_label(secret_val);
                let replacement = format!("[REDACTED:{}]", pattern);
                let next = replace_bytes(&result, needle, replacement.as_bytes());
                result.zeroize();
                result = next;
                events.push(LeakEvent {
                    ts: now,
                    location: location.clone(),
                    severity: LeakSeverity::High,
                    secret_name: Some(secret_name.clone()),
                    pattern,
                    match_count: count,
                });
            }
        }

        if let Some(next) = self.redact_partial_runs(&result, None, &location, &mut events) {
            result.zeroize();
            result = next;
        }

        (result, events)
    }
}

/// Minimum run of consecutive managed-value bytes that is redacted when it
/// appears in a response without the rest of the value.
pub(crate) const PARTIAL_MIN_RUN: usize = 12;
/// Values shorter than this are matched exactly only.
const PARTIAL_MIN_VALUE_LEN: usize = 16;
/// Public prefixes (`sk-ant-api03-`, `sk_live_`) are searched for in the first
/// this-many bytes.
const PUBLIC_PREFIX_SCAN: usize = 16;
const PARTIAL_FILTER_WORDS: usize = 1024; // 65,536 bits, 8 KiB

/// Token-like values (API keys, JWTs) qualify for partial matching. Values
/// with spaces, `:` or `@` (passphrases, connection strings) do not, because
/// a 12-byte run of them can be ordinary text such as `localhost:5432`.
fn is_token_like(value: &[u8]) -> bool {
    value.len() >= PARTIAL_MIN_VALUE_LEN
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.+/=~".contains(b))
}

/// Length of a value's public prefix: through the last `-` or `_` in its
/// first [`PUBLIC_PREFIX_SCAN`] bytes. Masked displays show this prefix.
fn public_prefix_len(value: &[u8]) -> usize {
    let head = &value[..value.len().min(PUBLIC_PREFIX_SCAN)];
    head.iter()
        .rposition(|b| *b == b'-' || *b == b'_')
        .map(|i| i + 1)
        .unwrap_or(0)
}

/// Window starts eligible for partial matching: token-like values only, and
/// never a window that lies entirely inside the public prefix, so a masked
/// form such as `sk-ant-api03-...wxyz` is not redacted.
fn partial_window_starts(value: &[u8]) -> std::ops::Range<usize> {
    let eligible = is_token_like(value) && value.len() >= PARTIAL_MIN_RUN;
    let prefix = public_prefix_len(value);
    let first = prefix.saturating_sub(PARTIAL_MIN_RUN - 1);
    let last = if eligible {
        value.len() - PARTIAL_MIN_RUN + 1
    } else {
        0
    };
    first.min(last)..last
}

/// Prefilter bit for one [`PARTIAL_MIN_RUN`]-byte window.
///
/// Each window is hashed on its own from two loads, so the scan can hash just
/// the windows inside member runs without carrying rolling state across the
/// gaps, and neighbouring windows do not wait on each other's multiplies.
/// Collisions only cost a verification against the value.
fn window_bit(window: &[u8]) -> usize {
    const _: () = assert!(PARTIAL_MIN_RUN == 12);
    let head = u64::from_le_bytes(window[..8].try_into().expect("8-byte head"));
    let tail = u32::from_le_bytes(window[8..12].try_into().expect("4-byte tail"));
    let hash = head.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ u64::from(tail).wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
    // A multiply only carries bits upward, so the high input bytes barely
    // reach the top bits on their own; fold the high half back down first.
    ((hash ^ (hash >> 32)).wrapping_mul(0xD6E8_FEB8_6659_FD93) >> 48) as usize
}

/// Return a value-independent label for an exact vault-secret match.
///
/// Never derive response text, logs, or audit metadata from the secret itself:
/// even a prefix (or an entire short/non-ASCII value) crosses the value-blind
/// boundary that redaction is meant to enforce.
fn format_pattern_label(_value: &str) -> String {
    "vault-secret".to_string()
}

/// Haystacks shorter than this (nearly every response header value) are
/// scanned for a managed value's first byte; building a substring searcher
/// for each (header, value) pair costs more than that scan.
const SEARCHER_MIN_HAYSTACK: usize = 256;

/// Non-overlapping, left-to-right occurrences of `needle` in `haystack`.
/// Every response header and body is tested against every managed value, so
/// the common clean case must stay cheap: a value that cannot fit costs
/// nothing, and a short haystack is never worth a searcher.
fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > haystack.len() {
        return 0;
    }
    if haystack.len() >= SEARCHER_MIN_HAYSTACK {
        return memchr::memmem::find_iter(haystack, needle).count();
    }
    let mut count = 0;
    let mut cursor = 0;
    while let Some(offset) = memchr::memchr(needle[0], &haystack[cursor..]) {
        cursor += offset;
        if haystack[cursor..].starts_with(needle) {
            count += 1;
            cursor += needle.len();
        } else {
            cursor += 1;
        }
    }
    count
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(haystack.len());
    let mut cursor = 0;
    if !needle.is_empty() {
        for start in memchr::memmem::find_iter(haystack, needle) {
            result.extend_from_slice(&haystack[cursor..start]);
            result.extend_from_slice(replacement);
            cursor = start + needle.len();
        }
    }
    result.extend_from_slice(&haystack[cursor..]);
    result
}

/// The interceptor injects configured route-owned secrets into fixed auth
/// headers and scrubs real secrets from API responses to prevent leakage.
/// Client-controlled phantom-token substitution is disabled in this release.
#[derive(Clone)]
pub struct Interceptor {
    /// env var / secret name -> real_secret_value (for configured header injection)
    named_secrets: HashMap<String, SecretValue>,
    /// Scrubber over every session token's value. Built once per session and
    /// shared by its requests, so a request neither copies the session's
    /// secret values nor rebuilds the match filters.
    session_scrubber: Arc<ResponseScrubber>,
    /// Number of session token mappings.
    token_count: usize,
}

impl Interceptor {
    /// Create a new interceptor with a mapping of phantom tokens to real secrets.
    pub fn new(mappings: HashMap<String, String>) -> Self {
        Self::new_with_named(mappings, HashMap::new())
    }

    /// Create a new interceptor with token mappings and name-addressable
    /// secrets for routes that inject credentials via configured headers.
    pub fn new_with_named(
        mappings: HashMap<String, String>,
        named_mappings: HashMap<String, String>,
    ) -> Self {
        let session_scrubber = Arc::new(ResponseScrubber::from_token_map(&mappings));
        let token_count = mappings.len();
        // The scrubber holds its own zeroizing copies; erase the caller's.
        for (_, mut secret) in mappings {
            secret.zeroize();
        }
        let named_secrets = named_mappings
            .into_iter()
            .map(|(name, secret)| (name, SecretValue::new(secret)))
            .collect();
        Self {
            named_secrets,
            session_scrubber,
            token_count,
        }
    }

    /// Create an interceptor from explicitly named token mappings. This is
    /// the production constructor used by CLI sessions.
    pub fn new_scoped(
        mappings: HashMap<String, (String, String)>,
        named_mappings: HashMap<String, String>,
    ) -> Self {
        let values = mappings
            .into_iter()
            .map(|(token, (_, value))| (token, value))
            .collect();
        Self::new_with_named(values, named_mappings)
    }

    /// Format a header value using a configured secret name.
    pub fn format_header_for_secret_key(&self, format: &str, secret_key: &str) -> Option<String> {
        self.named_secrets
            .get(secret_key)
            .map(|secret| format.replace("{secret}", &secret.value))
    }

    /// Build an HTTP Basic `Authorization` value whose password is the vault
    /// value for `secret_key`. `username` must be a non-secret identifier the
    /// caller has already validated (it must not contain `:`). Intermediate
    /// buffers holding the secret are zeroized on drop.
    pub fn format_basic_auth_for_secret_key(
        &self,
        username: &str,
        secret_key: &str,
    ) -> Option<zeroize::Zeroizing<String>> {
        use base64::Engine as _;
        if username.contains(':') {
            return None;
        }
        let secret = self.named_secrets.get(secret_key)?;
        let mut pair = zeroize::Zeroizing::new(String::with_capacity(
            username.len() + 1 + secret.value.len(),
        ));
        pair.push_str(username);
        pair.push(':');
        pair.push_str(secret.as_str());
        // Encode straight into a zeroizing buffer of the exact length.
        // `encode_slice` writes into the caller's buffer with no internal
        // staging copy, unlike `encode_string`'s chunked stack buffer.
        let encoded_len = base64::encoded_len(pair.len(), true)?;
        let mut encoded = zeroize::Zeroizing::new(vec![0u8; encoded_len]);
        let written = base64::engine::general_purpose::STANDARD
            .encode_slice(pair.as_bytes(), encoded.as_mut_slice())
            .ok()?;
        let encoded = encoded.get(..written)?;
        let mut value =
            zeroize::Zeroizing::new(String::with_capacity("Basic ".len() + encoded.len()));
        value.push_str("Basic ");
        value.push_str(std::str::from_utf8(encoded).ok()?);
        Some(value)
    }

    /// Number of token mappings.
    pub fn len(&self) -> usize {
        self.token_count
    }

    pub fn is_empty(&self) -> bool {
        self.token_count == 0
    }

    /// The response scrubber for one request: this session's token values,
    /// plus one optional request-specific value the proxy derived from a
    /// vault value and sent upstream, as `(secret_key_name, derived_value)`.
    /// Used for the encoded `base64(username:secret)` of a Basic route: an
    /// upstream that echoes it would otherwise hand the client a trivially
    /// decodable credential. Without one, every request shares the session's
    /// scrubber.
    pub fn to_response_scrubber_with_injected(
        &self,
        injected: Option<(&str, &str)>,
    ) -> Arc<ResponseScrubber> {
        match injected.filter(|(_, value)| !value.is_empty()) {
            Some((name, value)) => Arc::new(self.session_scrubber.with_value(name, value)),
            None => Arc::clone(&self.session_scrubber),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pair filter admits every two-byte opening of a credential prefix
    /// and managed value, and an empty or one-byte value never narrows it.
    #[test]
    fn pair_filter_admits_every_match_opening() {
        for spec in FORMAT_SPECS {
            assert!(spec.prefix.len() >= 2, "{} prefix too short", spec.label);
        }
        let named: HashMap<String, String> = [
            ("LONG".to_string(), "zq-value-0123".to_string()),
            ("ONE".to_string(), "Q".to_string()),
        ]
        .into();
        let analyzer = ResponseLeakAnalyzer::new(&named);
        for spec in FORMAT_SPECS {
            assert!(analyzer.can_start_pair(spec.prefix[0], spec.prefix[1]));
        }
        assert!(analyzer.can_start_pair(b'z', b'q'));
        assert!((0..=u8::MAX).all(|second| analyzer.can_start_pair(b'Q', second)));
        assert!(!analyzer.can_start_pair(b's', b'o'));
        assert!(!analyzer.can_start_pair(b'z', b'z'));
    }

    /// The first-byte scan and the substring searcher must both count and
    /// replace exactly like the standard library, including self-overlapping
    /// needles and haystacks on either side of the switch between them.
    #[test]
    fn occurrence_helpers_match_the_standard_library_at_every_haystack_size() {
        let needles = ["a", "aa", "aba", "ab", "fixture-needle-0123456789"];
        let units = ["a", "ab", "aab", "abab-", "x", "fixture-needle-0123456789a"];
        for needle in needles {
            for unit in units {
                for len in [0, 1, 2, 3, 25, 26, 255, 256, 257, 700] {
                    let haystack: String = unit.chars().cycle().take(len).collect();
                    assert_eq!(
                        count_occurrences(haystack.as_bytes(), needle.as_bytes()),
                        haystack.matches(needle).count(),
                        "count of {needle:?} in {len} bytes of {unit:?}"
                    );
                    assert_eq!(
                        replace_bytes(haystack.as_bytes(), needle.as_bytes(), b"[R]"),
                        haystack.replace(needle, "[R]").into_bytes(),
                        "replace of {needle:?} in {len} bytes of {unit:?}"
                    );
                }
            }
        }
        assert_eq!(count_occurrences(b"abc", b""), 0);
        assert_eq!(replace_bytes(b"abc", b"", b"[R]"), b"abc");
    }

    /// The sampled run scan finds exactly the runs a check of every window
    /// finds: runs at any offset, of any length, crossing sample positions,
    /// touching the input's ends, and separated by bytes no value contains.
    #[test]
    fn partial_runs_match_a_check_of_every_window() {
        use rand::{Rng, SeedableRng};
        let values = [
            "fixture-partial-value-0123456789abcdefXYZ",
            "fixture_other.value+0123/=~ghijklmnopq",
            "fixture-aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ];
        let analyzer = ResponseLeakAnalyzer::new(
            &values
                .iter()
                .enumerate()
                .map(|(n, value)| (format!("FIXTURE_KEY_{n}"), value.to_string()))
                .collect(),
        );
        let reference = |input: &[u8]| {
            let mut runs: Vec<(usize, usize, usize)> = Vec::new();
            for (start, window) in input.windows(PARTIAL_MIN_RUN).enumerate() {
                let Some(index) = (0..analyzer.vault_values.len()).position(|index| {
                    let value = analyzer.vault_values[index].0.as_str().as_bytes();
                    partial_window_starts(value)
                        .any(|at| &value[at..at + PARTIAL_MIN_RUN] == window)
                }) else {
                    continue;
                };
                let end = start + PARTIAL_MIN_RUN;
                match runs.last_mut() {
                    Some(last) if start <= last.1 => last.1 = last.1.max(end),
                    _ => runs.push((start, end, index)),
                }
            }
            runs
        };
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x5eed);
        let filler = b"abcdefXYZ0123456789-_ \":,{}\n\xff";
        let mut cases_with_runs = 0;
        for case in 0..3000 {
            let len = rng.gen_range(0..200);
            let mut input: Vec<u8> = (0..len)
                .map(|_| filler[rng.gen_range(0..filler.len())])
                .collect();
            for _ in 0..rng.gen_range(0..4) {
                let value = values[rng.gen_range(0..values.len())].as_bytes();
                let from = rng.gen_range(0..value.len());
                let to = rng.gen_range(from..=value.len());
                let at = rng.gen_range(0..=input.len());
                input.splice(at..at, value[from..to].iter().copied());
            }
            let runs = analyzer.partial_runs(&input);
            assert_eq!(
                runs,
                reference(&input),
                "case {case}, {} bytes",
                input.len()
            );
            cases_with_runs += usize::from(!runs.is_empty());
        }
        assert!(cases_with_runs > 1000, "{cases_with_runs} cases had runs");
    }

    /// A value is found in a header-sized input and in a body-sized one, in
    /// text and in bytes that are not UTF-8.
    #[test]
    fn managed_value_is_redacted_in_short_and_long_inputs() {
        let secret = "fixture-managed-value-0123456789";
        let analyzer = ResponseLeakAnalyzer::new(&HashMap::from([(
            "FIXTURE_KEY".to_string(),
            secret.to_string(),
        )]));
        for padding in [0, SEARCHER_MIN_HAYSTACK * 2] {
            let text = format!("{}id={secret};", " ".repeat(padding));
            let (scrubbed, events) = analyzer.analyze_header("x-echo", &text);
            assert!(!scrubbed.contains(secret), "padding {padding}");
            assert_eq!(events.len(), 1, "padding {padding}");
            assert_eq!(events[0].match_count, 1, "padding {padding}");

            let mut bytes = vec![0xff; padding];
            bytes.extend_from_slice(secret.as_bytes());
            bytes.push(0xfe);
            let (scrubbed, events) = analyzer.analyze_body(&bytes);
            assert_eq!(count_occurrences(&scrubbed, secret.as_bytes()), 0);
            assert_eq!(events.len(), 1, "padding {padding}");
            assert_eq!(scrubbed.last(), Some(&0xfe));
        }
    }

    /// Requests without a derived value share the session's one scrubber. A
    /// Basic route's derived value gets its own, and never joins the shared
    /// one, so it cannot outlive its request.
    #[test]
    fn requests_share_the_session_scrubber_except_for_a_derived_value() {
        let secret = "fixture-session-value-0123456789";
        let derived = "Zml4dHVyZS1kZXJpdmVkLXZhbHVlLTAxMjM0NTY3ODk=";
        let interceptor = Interceptor::new_scoped(
            HashMap::from([(
                "phm_fixture".to_string(),
                ("FIXTURE_KEY".to_string(), secret.to_string()),
            )]),
            HashMap::new(),
        );
        let shared = interceptor.to_response_scrubber_with_injected(None);
        assert!(Arc::ptr_eq(
            &shared,
            &interceptor.to_response_scrubber_with_injected(None)
        ));
        assert!(Arc::ptr_eq(
            &shared,
            &interceptor.to_response_scrubber_with_injected(Some(("FIXTURE_KEY", "")))
        ));
        assert!(Arc::ptr_eq(
            &shared,
            &interceptor.clone().to_response_scrubber_with_injected(None)
        ));

        let body = format!("{secret} {derived}");
        let own = interceptor.to_response_scrubber_with_injected(Some(("FIXTURE_KEY", derived)));
        assert!(!Arc::ptr_eq(&shared, &own));
        let (out, _) = own.scrub_buffered(Some("text/plain"), body.as_bytes());
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains(secret) && !out.contains(derived), "{out}");

        let (out, _) = interceptor
            .to_response_scrubber_with_injected(None)
            .scrub_buffered(Some("text/plain"), body.as_bytes());
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains(secret), "{out}");
        assert!(out.contains(derived), "{out}");
    }

    #[test]
    fn format_header_for_secret_key_uses_named_secret() {
        let secret = "fixture-value-12345";
        let interceptor = Interceptor::new_scoped(
            HashMap::new(),
            HashMap::from([("OPENAI_API_KEY".to_string(), secret.to_string())]),
        );
        assert_eq!(
            interceptor.format_header_for_secret_key("Bearer {secret}", "OPENAI_API_KEY"),
            Some(format!("Bearer {secret}"))
        );
        assert_eq!(
            interceptor.format_header_for_secret_key("Bearer {secret}", "MISSING"),
            None
        );
    }

    #[test]
    fn basic_auth_value_uses_vault_password_and_rejects_bad_usernames() {
        use base64::Engine as _;
        use rand::RngCore;
        let mut random = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut random);
        let secret_value = hex::encode(random);
        let secret = secret_value.as_str();
        let interceptor = Interceptor::new_scoped(
            HashMap::new(),
            HashMap::from([("BASIC_SECRET".to_string(), secret.to_string())]),
        );
        let value = interceptor
            .format_basic_auth_for_secret_key("acct", "BASIC_SECRET")
            .unwrap();
        let expected = base64::engine::general_purpose::STANDARD.encode(format!("acct:{secret}"));
        assert_eq!(value.as_str(), format!("Basic {expected}"));
        // Every padding length round-trips and no reallocation is needed.
        for password_len in 0..6 {
            let password = secret_value[..password_len].to_string();
            let interceptor = Interceptor::new_scoped(
                HashMap::new(),
                HashMap::from([("BASIC_SECRET".to_string(), password.clone())]),
            );
            let value = interceptor
                .format_basic_auth_for_secret_key("u", "BASIC_SECRET")
                .unwrap();
            let expected =
                base64::engine::general_purpose::STANDARD.encode(format!("u:{password}"));
            assert_eq!(value.as_str(), format!("Basic {expected}"));
            assert_eq!(value.capacity(), value.len());
        }
        assert!(interceptor
            .format_basic_auth_for_secret_key("a:b", "BASIC_SECRET")
            .is_none());
        assert!(interceptor
            .format_basic_auth_for_secret_key("acct", "MISSING")
            .is_none());
    }
}
