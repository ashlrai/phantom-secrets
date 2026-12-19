pub mod account_ops;
pub mod agent;
pub mod analytics;
pub mod audit;
pub mod audit_export;
pub mod auth;
pub mod blob_format;
pub mod calendar;
pub mod checkout_identity;
pub mod clock;
pub mod cloud;
mod cloud_http;
pub mod config;
pub mod crypto_registry;
pub mod digest;
pub mod dotenv;
pub mod env_scope;
pub mod error;
pub mod fs;
pub mod gitignore;
pub mod home;
pub mod importers;
pub mod interactive_warn;
pub mod issuance;
pub mod leak_correlation;
pub mod linked_checkout;
pub mod locus;
pub mod managed_dotenv;
pub mod mcp_approval;
pub mod noninteractive;
pub mod package_scripts;
pub mod precommit_hook;
mod provider_http;
pub mod redact;
pub mod report;
pub mod rotation_provider;
pub mod rotation_strategy;
pub mod secret_detector;
pub mod secret_json;
pub mod secret_ref;
pub mod sync;
pub mod team_crypto;
#[cfg(feature = "pq-hybrid")]
pub mod team_crypto_pq;

/// True when this build of `phantom-core` includes the experimental `pq-hybrid`
/// feature (X-Wing team key share library). Read by `phantom doctor --pq`.
pub const PQ_HYBRID_COMPILED: bool = cfg!(feature = "pq-hybrid");
pub mod teams;
pub mod teams_vault;
pub mod token;
pub mod validation_scheduler;
pub mod validator;
pub mod why;
pub mod workspace_request;

thread_local! {
    static PROCESS_ENV_LOCK_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PROCESS_ENV_LOCK_GUARD: std::cell::RefCell<Option<std::sync::MutexGuard<'static, ()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A process-wide environment mutex that is re-entrant on one thread.
///
/// Tests hold this guard while temporarily overriding `HOME`, and production
/// filesystem-root discovery takes the same guard while reading environment
/// state. Root discovery can therefore be nested inside a test's guarded call;
/// a plain `Mutex` deadlocks in that case, while crate-local mutexes race.
#[doc(hidden)]
pub struct ProcessEnvMutex(std::sync::Mutex<()>);

#[doc(hidden)]
pub struct ProcessEnvGuard {
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl ProcessEnvMutex {
    const fn new() -> Self {
        Self(std::sync::Mutex::new(()))
    }

    pub fn lock(&'static self) -> std::sync::LockResult<ProcessEnvGuard> {
        let nested = PROCESS_ENV_LOCK_DEPTH.with(|depth| {
            let current = depth.get();
            if current > 0 {
                depth.set(current + 1);
                true
            } else {
                false
            }
        });
        if nested {
            return Ok(ProcessEnvGuard {
                _not_send: std::marker::PhantomData,
            });
        }

        match self.0.lock() {
            Ok(guard) => {
                PROCESS_ENV_LOCK_GUARD.with(|slot| {
                    debug_assert!(slot.borrow().is_none());
                    *slot.borrow_mut() = Some(guard);
                });
                PROCESS_ENV_LOCK_DEPTH.with(|depth| depth.set(1));
                Ok(ProcessEnvGuard {
                    _not_send: std::marker::PhantomData,
                })
            }
            Err(poisoned) => {
                PROCESS_ENV_LOCK_GUARD.with(|slot| {
                    debug_assert!(slot.borrow().is_none());
                    *slot.borrow_mut() = Some(poisoned.into_inner());
                });
                PROCESS_ENV_LOCK_DEPTH.with(|depth| depth.set(1));
                Err(std::sync::PoisonError::new(ProcessEnvGuard {
                    _not_send: std::marker::PhantomData,
                }))
            }
        }
    }
}

impl Drop for ProcessEnvGuard {
    fn drop(&mut self) {
        PROCESS_ENV_LOCK_DEPTH.with(|depth| {
            let current = depth.get();
            debug_assert!(current > 0, "process environment guard depth underflow");
            let remaining = current.saturating_sub(1);
            depth.set(remaining);
            if remaining == 0 {
                PROCESS_ENV_LOCK_GUARD.with(|slot| {
                    let guard = slot.borrow_mut().take();
                    debug_assert!(guard.is_some());
                    drop(guard);
                });
            }
        });
    }
}

/// Process-wide serialization for code that reads or mutates environment
/// variables which influence Phantom's filesystem roots.
///
/// This is public only so Phantom workspace crates and their test suites share
/// one lock instead of accidentally coordinating on crate-local mutexes.
#[doc(hidden)]
pub static PROCESS_ENV_LOCK: ProcessEnvMutex = ProcessEnvMutex::new();

/// Crate-wide test helpers: a single `ENV_LOCK` shared by all modules whose
/// tests mutate process-wide env vars (`HOME`, `PHANTOM_AUDIT`, etc.).
/// Using separate per-module statics causes data-races when cargo runs tests
/// from different modules in parallel within the same test binary.
#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) use crate::PROCESS_ENV_LOCK as ENV_LOCK;

    use std::path::Path;
    use tempfile::TempDir;

    /// Acquire the crate-wide [`ENV_LOCK`], tolerating a poisoned lock so one
    /// panicking test never cascades into the rest of the suite. Hold the
    /// returned guard for any test that mutates process-wide environment
    /// variables or relies on the ambient audit log (`guard_mock_issuance`
    /// emits a `grant.issuance.mock` event, which a concurrently repointed
    /// `HOME`/`PHANTOM_AUDIT` would miscount): without the lock those effects
    /// overlap across tests run in parallel within the same binary.
    pub(crate) fn env_lock() -> crate::ProcessEnvGuard {
        ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Holds `ENV_LOCK` and restores every overridden variable on drop,
    /// including when a test panics.
    pub(crate) struct ScopedEnv {
        _guard: crate::ProcessEnvGuard,
        previous: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl ScopedEnv {
        pub(crate) fn new(overrides: &[(&'static str, Option<&std::ffi::OsStr>)]) -> Self {
            let guard = env_lock();
            let mut previous = Vec::with_capacity(overrides.len());
            for &(key, value) in overrides {
                previous.push((key, std::env::var_os(key)));
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
            Self {
                _guard: guard,
                previous,
            }
        }
    }

    impl Drop for ScopedEnv {
        fn drop(&mut self) {
            for (key, value) in self.previous.drain(..).rev() {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    /// Run `test` with `HOME` pointed at a fresh temporary directory,
    /// serialized under [`ENV_LOCK`]. The prior `HOME` (present or absent) is
    /// restored before the guard is released, and the directory lives for the
    /// call so `test` can build state paths inside it.
    pub(crate) fn with_temp_home<F, T>(test: F) -> T
    where
        F: FnOnce(&TempDir) -> T,
    {
        let _guard = env_lock();
        let home = TempDir::new().unwrap();
        let previous = std::env::var_os("HOME");
        std::env::set_var("HOME", home.path());
        let result = test(&home);
        match previous {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        result
    }

    /// Run `test` with `HOME` pointed at a fresh temporary directory and
    /// `PHANTOM_AUDIT=1`, serialized under [`ENV_LOCK`] and restoring both
    /// variables afterwards. `test` receives the temporary home's path.
    pub(crate) fn with_audit_home<F, T>(test: F) -> T
    where
        F: FnOnce(&Path) -> T,
    {
        let _guard = env_lock();
        let home = TempDir::new().unwrap();
        let previous_home = std::env::var_os("HOME");
        let previous_audit = std::env::var_os("PHANTOM_AUDIT");
        std::env::set_var("HOME", home.path());
        std::env::set_var("PHANTOM_AUDIT", "1");
        let result = test(home.path());
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        match previous_audit {
            Some(value) => std::env::set_var("PHANTOM_AUDIT", value),
            None => std::env::remove_var("PHANTOM_AUDIT"),
        }
        result
    }

    /// Run `test` with `PHANTOM_AUDIT` cleared, serialized under [`ENV_LOCK`]
    /// and restoring it afterwards.
    pub(crate) fn with_audit_disabled<F, T>(test: F) -> T
    where
        F: FnOnce() -> T,
    {
        let _guard = env_lock();
        let previous = std::env::var_os("PHANTOM_AUDIT");
        std::env::remove_var("PHANTOM_AUDIT");
        let result = test();
        match previous {
            Some(value) => std::env::set_var("PHANTOM_AUDIT", value),
            None => std::env::remove_var("PHANTOM_AUDIT"),
        }
        result
    }

    /// Run `test` with env var `name` set to `value`, serialized under
    /// [`ENV_LOCK`] and restoring the prior value afterwards.
    pub(crate) fn with_env_var<F, T>(name: &str, value: &str, test: F) -> T
    where
        F: FnOnce() -> T,
    {
        let _guard = env_lock();
        let previous = std::env::var_os(name);
        std::env::set_var(name, value);
        let result = test();
        match previous {
            Some(saved) => std::env::set_var(name, saved),
            None => std::env::remove_var(name),
        }
        result
    }
}

#[cfg(test)]
mod process_env_lock_tests {
    use super::PROCESS_ENV_LOCK;

    #[test]
    fn process_environment_lock_is_same_thread_reentrant() {
        let outer = PROCESS_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let inner = PROCESS_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        drop(inner);
        drop(outer);

        PROCESS_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }

    #[test]
    fn process_environment_lock_still_serializes_threads() {
        let outer = PROCESS_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _guard = PROCESS_ENV_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tx.send(()).unwrap();
        });

        assert!(rx
            .recv_timeout(std::time::Duration::from_millis(50))
            .is_err());
        drop(outer);
        rx.recv_timeout(std::time::Duration::from_secs(1)).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn scoped_env_restores_variables_after_unwind() {
        const KEY: &str = "PHANTOM_TEST_SCOPED_ENV_UNWIND";
        let before = std::env::var_os(KEY);
        let outcome = std::panic::catch_unwind(|| {
            let _env = crate::test_support::ScopedEnv::new(&[(
                KEY,
                Some(std::ffi::OsStr::new("temporary")),
            )]);
            assert_eq!(std::env::var(KEY).as_deref(), Ok("temporary"));
            panic!("simulated test failure");
        });
        assert!(outcome.is_err());
        assert_eq!(std::env::var_os(KEY), before);
    }
}
