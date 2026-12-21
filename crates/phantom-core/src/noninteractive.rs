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

/// Whether stdin, stdout, and stderr are all attached to a terminal: the
/// precondition every trusted-terminal ceremony checks before it prompts.
/// This is the one implementation; callers keep their own refusal message.
pub fn terminals_attached() -> bool {
    std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::io::stderr().is_terminal()
}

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

/// Best-effort [`require`] at process start, before any work can reach the
/// keychain (the cloud token and lease-key readers do so without opening a
/// vault). A failure here is not final: every credential open calls
/// [`require`] again and stops if dialogs still cannot be disabled.
pub fn enforce() {
    let _ = require();
}

/// Disable Keychain UI for the rest of this process when [`must_not_prompt`].
/// On macOS the caller must stop before opening a credential if this fails.
pub fn require() -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use security_framework::os::macos::keychain::{KeychainUserInteractionLock, SecKeychain};
        static LOCK: std::sync::Mutex<Option<KeychainUserInteractionLock>> =
            std::sync::Mutex::new(None);

        retain_if_required(must_not_prompt(), &LOCK, SecKeychain::disable_user_interaction)
            .map_err(|error| std::io::Error::other(format!(
                "Could not disable macOS Keychain prompts (OSStatus {}). Check Keychain access and retry.",
                error.code()
            )))?;
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn retain_if_required<T, E>(
    required: bool,
    retained: &std::sync::Mutex<Option<T>>,
    disable: impl FnOnce() -> Result<T, E>,
) -> Result<(), E> {
    if required {
        let mut guard = retained.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            // Dropping the framework guard would re-enable UI. Only retain a
            // successful installation so a later attempt can retry a failure.
            *guard = Some(disable()?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn interactive_first_access_does_not_prevent_later_enforcement() {
        let guard = Mutex::new(None);
        retain_if_required(false, &guard, || -> Result<(), ()> {
            panic!("interactive")
        })
        .unwrap();
        assert_eq!(
            retain_if_required(true, &guard, || Err("denied")),
            Err("denied")
        );
        assert!(guard.lock().unwrap().is_none());
        retain_if_required(true, &guard, || Ok::<_, ()>(())).unwrap();
        retain_if_required(true, &guard, || -> Result<(), ()> {
            panic!("already installed")
        })
        .unwrap();
        assert!(guard.lock().unwrap().is_some());
    }

    #[test]
    fn concurrent_readers_install_only_one_guard() {
        let guard = Mutex::new(None);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|threads| {
            for _ in 0..8 {
                threads.spawn(|| {
                    retain_if_required(true, &guard, || {
                        calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        Ok::<_, ()>(())
                    })
                    .unwrap()
                });
            }
        });
        assert_eq!(calls.into_inner(), 1);
    }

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
