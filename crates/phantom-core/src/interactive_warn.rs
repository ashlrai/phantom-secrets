//! Durability warnings for operators.
//!
//! A JSON command that copies the warning into its receipt holds a
//! [`SuppressGuard`] so the same text is not also printed on stderr. The guard
//! is thread-local and resets when dropped. Commands whose JSON has no
//! durability field, such as `phantom audit path --json`, must not arm it.

use std::cell::Cell;
use std::marker::PhantomData;

thread_local! {
    static SUPPRESS_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// Suppresses [`emit`] on this thread until dropped.
pub struct SuppressGuard {
    _thread: PhantomData<*const ()>,
}

impl SuppressGuard {
    pub fn arm() -> Self {
        SUPPRESS_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
        Self {
            _thread: PhantomData,
        }
    }
}

impl Drop for SuppressGuard {
    fn drop(&mut self) {
        SUPPRESS_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

pub fn emit(message: &str) {
    if !suppressed() {
        eprintln!("{message}");
    }
}

pub fn suppressed() -> bool {
    SUPPRESS_DEPTH.with(|depth| depth.get() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppress_guard_resets_when_dropped() {
        assert!(!suppressed());
        {
            let outer = SuppressGuard::arm();
            assert!(suppressed());
            {
                let _inner = SuppressGuard::arm();
                assert!(suppressed());
                drop(outer);
                assert!(suppressed());
            }
            assert!(!suppressed());
        }
        assert!(!suppressed());
    }

    #[test]
    fn suppression_is_per_thread() {
        let _guard = SuppressGuard::arm();
        assert!(suppressed());
        std::thread::spawn(|| assert!(!suppressed()))
            .join()
            .unwrap();
        assert!(suppressed());
    }

    #[test]
    fn dropping_in_any_order_never_underflows() {
        let a = SuppressGuard::arm();
        let b = SuppressGuard::arm();
        drop(a);
        assert!(suppressed());
        drop(b);
        assert!(!suppressed());
        // A fresh arm after full release suppresses again.
        let _c = SuppressGuard::arm();
        assert!(suppressed());
    }
}
