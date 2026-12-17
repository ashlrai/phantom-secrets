//! Trusted-terminal preconditions shared by interactive ceremonies.

/// Whether stdin, stdout, and stderr are all attached to a terminal: the
/// precondition every trusted-terminal ceremony checks before it prompts.
/// Each caller keeps its own refusal message.
pub fn terminals_attached() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::io::stderr().is_terminal()
}
