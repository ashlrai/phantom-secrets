//! Prompt-free Keychain access for agents.
//!
//! A background agent that hits a Keychain item whose access list does not
//! name it makes macOS raise a SecurityAgent password dialog on the owner's
//! screen. Retried in a loop, that is the "endless stream of password
//! prompts" failure. Phantom is the single reader of its own items, and when
//! it is not attached to a human terminal it tells Keychain Services never to
//! show UI: a read that would have prompted fails immediately with
//! `errSecInteractionNotAllowed` instead, and the caller gets a normal error.
//!
//! Opt-outs (humans only): run from a terminal, or set
//! `PHANTOM_KEYCHAIN_INTERACTIVE=1`. Force prompt-free even in a terminal with
//! `PHANTOM_KEYCHAIN_NONINTERACTIVE=1`.

use std::io::IsTerminal;

/// Whether this process must never trigger a Keychain dialog.
pub fn must_not_prompt() -> bool {
    must_not_prompt_with(
        std::env::var("PHANTOM_KEYCHAIN_NONINTERACTIVE")
            .ok()
            .as_deref(),
        std::env::var("PHANTOM_KEYCHAIN_INTERACTIVE")
            .ok()
            .as_deref(),
        std::io::stdin().is_terminal(),
    )
}

fn must_not_prompt_with(force_off: Option<&str>, force_on: Option<&str>, tty: bool) -> bool {
    if force_off == Some("1") {
        return true;
    }
    if force_on == Some("1") {
        return false;
    }
    !tty
}

/// Disable Keychain UI for the rest of this process when [`must_not_prompt`].
/// Idempotent; a no-op off macOS (keyutils and Secret Service never prompt).
pub fn enforce() {
    #[cfg(target_os = "macos")]
    {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            if must_not_prompt() {
                if let Ok(lock) =
                    security_framework::os::macos::keychain::SecKeychain::disable_user_interaction()
                {
                    // Dropping the lock re-enables UI; keep it off for the process.
                    std::mem::forget(lock);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::must_not_prompt_with;

    #[test]
    fn agents_without_a_terminal_never_prompt() {
        assert!(must_not_prompt_with(None, None, false));
        assert!(!must_not_prompt_with(None, None, true));
    }

    #[test]
    fn explicit_flags_win_and_force_off_beats_force_on() {
        assert!(must_not_prompt_with(Some("1"), None, true));
        assert!(!must_not_prompt_with(None, Some("1"), false));
        assert!(must_not_prompt_with(Some("1"), Some("1"), true));
    }
}
