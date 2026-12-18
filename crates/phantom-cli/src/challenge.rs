//! Shared plumbing for the trusted-terminal typed-challenge ceremonies.
//!
//! Every ceremony prints a preamble naming the exact effect, asks the operator
//! to retype a challenge, and refuses on any byte-level mismatch before state
//! changes. The preamble text and mismatch refusal stay at each call site —
//! tests pin their exact wording — while the terminal plumbing lives here once.

use anyhow::Result;
use serde::Serialize;
use std::io::{BufRead, Write};

/// Run `f` with the three locked terminal handles a trusted-terminal ceremony
/// needs: stdin as the line reader, stdout for the "> " prompt, and stderr for
/// the plan preamble.
pub fn with_terminal_handles<T>(
    f: impl FnOnce(&mut dyn BufRead, &mut dyn Write, &mut dyn Write) -> Result<T>,
) -> Result<T> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    f(&mut reader, &mut stdout, &mut stderr)
}

/// Render `plan` as pretty JSON and derive the exact typed challenge
/// `<prefix> <nonce> <sha256(plan-json)>`.
///
/// The returned pair is `(plan_json, expected_challenge)` so the caller can
/// print both in its own preamble.
pub fn plan_challenge(
    plan: &impl Serialize,
    prefix: &str,
    nonce: &str,
) -> Result<(String, String)> {
    let plan_json = serde_json::to_string_pretty(plan)?;
    let digest = phantom_core::digest::sha256_hex(plan_json.as_bytes());
    Ok((plan_json, format!("{prefix} {nonce} {digest}")))
}

/// Write `prompt_text` (for example "> " or "Type `{challenge}` to continue: ")
/// to `prompt`, flush, and read one line from `reader`.
///
/// The line keeps its ending and leading whitespace; the caller applies the
/// exact trim its comparison uses. A read failure surfaces as `io::Error`;
/// callers that want context attach their own `.context(..)` message.
pub fn read_challenge_response(
    reader: &mut (impl BufRead + ?Sized),
    prompt: &mut (impl Write + ?Sized),
    prompt_text: &str,
) -> std::io::Result<String> {
    write!(prompt, "{prompt_text}")?;
    prompt.flush()?;
    let mut response = String::new();
    reader.read_line(&mut response)?;
    Ok(response)
}
