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

/// The warning every typed-effect ceremony prints under its preamble.
pub const AGENT_AUTHORITY_WARNING: &str = "Approve only if this terminal is outside the requesting agent's authority; a same-user shell or agent-controlled PTY can automate this ceremony.";

/// The shared typed-effect ceremony: write `preamble` and
/// [`AGENT_AUTHORITY_WARNING`] to `writer`, prompt with
/// "Type `{challenge}` to continue: ", and return the raw typed line.
///
/// The terminal-attachment check, the comparison (exact line or trimmed) and
/// the mismatch refusal stay with each caller, since each pins its own.
pub fn read_typed_effect_response(
    reader: &mut (impl BufRead + ?Sized),
    writer: &mut (impl Write + ?Sized),
    preamble: &str,
    challenge: &str,
) -> std::io::Result<String> {
    writeln!(writer, "{preamble}")?;
    writeln!(writer, "{AGENT_AUTHORITY_WARNING}")?;
    read_challenge_response(reader, writer, &format!("Type `{challenge}` to continue: "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    #[derive(Serialize)]
    struct Plan {
        action: &'static str,
        name: &'static str,
    }

    #[test]
    fn plan_challenge_returns_pretty_json_and_its_sha256() {
        let plan = Plan {
            action: "logout",
            name: "default",
        };
        let (json, challenge) = plan_challenge(&plan, "logout", "nonce-1").unwrap();

        // The plan the operator reads is pretty-printed.
        assert!(json.contains("\n"));
        assert!(json.contains("  \"action\": \"logout\""));

        // The challenge the operator must retype binds the exact plan bytes.
        let digest = phantom_core::digest::sha256_hex(json.as_bytes());
        assert_eq!(challenge, format!("logout nonce-1 {digest}"));

        // Deterministic for the same plan; the nonce separates ceremonies.
        assert_eq!(
            plan_challenge(&plan, "logout", "nonce-1").unwrap().1,
            challenge
        );
        assert_ne!(
            plan_challenge(&plan, "logout", "nonce-2").unwrap().1,
            challenge
        );
    }

    #[test]
    fn read_challenge_response_writes_the_prompt_then_returns_the_raw_line() {
        let mut input = b"  typed response  \nsecond line\n".as_slice();
        let mut prompt = Vec::new();
        let response =
            read_challenge_response(&mut input, &mut prompt, "Type X to continue: ").unwrap();

        // The prompt bytes reach the operator before any input is consumed,
        // and the line is returned verbatim — trimming is the caller's choice.
        assert_eq!(prompt, b"Type X to continue: ");
        assert_eq!(response, "  typed response  \n");

        // The next read continues after the consumed line; EOF yields "".
        let response = read_challenge_response(&mut input, &mut prompt, "> ").unwrap();
        assert_eq!(response, "second line\n");
        let response = read_challenge_response(&mut input, &mut prompt, "> ").unwrap();
        assert_eq!(response, "");
    }

    #[test]
    fn read_typed_effect_response_prints_preamble_warning_and_prompt_in_order() {
        let mut input = b" typed \n".as_slice();
        let mut output = Vec::new();
        let response =
            read_typed_effect_response(&mut input, &mut output, "Cloud effect: push", "go")
                .unwrap();
        assert_eq!(response, " typed \n");
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!("Cloud effect: push\n{AGENT_AUTHORITY_WARNING}\nType `go` to continue: ")
        );
    }

    #[test]
    fn read_challenge_response_surfaces_read_errors() {
        struct Failing;
        impl std::io::Read for Failing {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "reader unavailable",
                ))
            }
        }
        impl std::io::BufRead for Failing {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "reader unavailable",
                ))
            }
            fn consume(&mut self, _amt: usize) {}
        }

        let mut prompt = Vec::new();
        let error = read_challenge_response(&mut Failing, &mut prompt, "> ").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn with_terminal_handles_forwards_the_closures_result() {
        let value = with_terminal_handles(|_reader, _prompt, _diagnostic| Ok(42)).unwrap();
        assert_eq!(value, 42);

        let error = with_terminal_handles::<()>(|_reader, _prompt, _diagnostic| {
            anyhow::bail!("ceremony refused")
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "ceremony refused");
    }
}
