use crate::metadata::SecretMetadata;
use phantom_core::error::Result;
use phantom_core::validator::ValidationMetadata;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct MetadataCas {
    pub name: String,
    pub expected: Option<SecretMetadata>,
    pub replacement: Option<SecretMetadata>,
}

#[derive(Clone)]
pub struct ValidationMetadataCas {
    pub name: String,
    pub expected: Option<ValidationMetadata>,
    pub replacement: Option<ValidationMetadata>,
}

/// Trait for secret storage backends.
pub trait VaultBackend: Send + Sync {
    /// Store a secret value under a given name.
    fn store(&self, name: &str, value: &str) -> Result<()>;

    /// Retrieve a secret value by name. Returns `Zeroizing<String>` so the
    /// secret is scrubbed from memory on drop — callers cannot forget to zeroize.
    fn retrieve(&self, name: &str) -> Result<Zeroizing<String>>;

    /// Retrieve a secret for runtime injection after enforcing its lifecycle
    /// access mode. Real backends override this method so the metadata check
    /// and value read share one backend lock; the default remains fail-closed
    /// for custom backends that expose lifecycle metadata.
    fn retrieve_for_injection(&self, name: &str) -> Result<Zeroizing<String>> {
        ensure_secret_injectable(name, self.get_metadata(name)?.as_ref())?;
        self.retrieve(name)
    }

    /// [`retrieve_for_injection`](Self::retrieve_for_injection) for several
    /// names at once: one result per name, in order. The outer error is a
    /// backend failure that prevented every read (lock, unlock, corrupt
    /// store). Backends that pay a fixed cost per read (lock, sidecar parse,
    /// whole-vault decrypt) override this to pay it once; the default stays
    /// correct for every custom backend by reading one name at a time.
    fn retrieve_many_for_injection(
        &self,
        names: &[&str],
    ) -> Result<Vec<Result<Zeroizing<String>>>> {
        Ok(names
            .iter()
            .map(|name| self.retrieve_for_injection(name))
            .collect())
    }

    /// Delete a secret by name.
    fn delete(&self, name: &str) -> Result<()>;

    /// Atomically replace one secret value when its current value matches the
    /// expected before-image. `None` represents an absent entry. Backends that
    /// cannot provide a real atomic compare-and-swap must fail closed rather
    /// than emulate it with a racy retrieve/store sequence.
    fn compare_and_swap(
        &self,
        name: &str,
        expected: Option<&str>,
        replacement: Option<&str>,
    ) -> Result<bool> {
        let _ = (name, expected, replacement);
        Err(phantom_core::error::PhantomError::VaultError(
            "vault backend does not support atomic compare-and-swap".to_string(),
        ))
    }

    /// List all secret names stored in this vault.
    fn list(&self) -> Result<Vec<String>>;

    /// Check if a secret exists.
    fn exists(&self, name: &str) -> Result<bool> {
        Ok(self.list()?.contains(&name.to_string()))
    }

    /// Get the backend name for display purposes.
    fn backend_name(&self) -> &str;

    // ── Metadata / TTL ───────────────────────────────────────────────

    /// Retrieve metadata for a secret. Returns `None` if no metadata exists
    /// or if the backend does not support metadata.
    fn get_metadata(&self, name: &str) -> Result<Option<SecretMetadata>> {
        let _ = name;
        Ok(None)
    }

    /// Persist metadata for a secret. Unsupported backends fail closed so a
    /// caller can never report lifecycle policy success without persistence.
    fn set_metadata(&self, name: &str, meta: SecretMetadata) -> Result<()> {
        let _ = (name, meta);
        Err(phantom_core::error::PhantomError::VaultError(
            "vault backend does not support lifecycle metadata persistence".to_string(),
        ))
    }

    /// Atomically apply an exact-before batch of lifecycle metadata changes.
    /// Every named secret must exist, every before-image must match, and either
    /// the whole batch commits or no metadata changes. Unsupported backends
    /// fail closed.
    fn compare_and_swap_metadata_batch(&self, changes: &[MetadataCas]) -> Result<bool> {
        let _ = changes;
        Err(phantom_core::error::PhantomError::VaultError(
            "vault backend does not support atomic metadata compare-and-swap".to_string(),
        ))
    }

    fn compare_and_swap_metadata(
        &self,
        name: &str,
        expected: Option<&SecretMetadata>,
        replacement: Option<SecretMetadata>,
    ) -> Result<bool> {
        self.compare_and_swap_metadata_batch(&[MetadataCas {
            name: name.to_string(),
            expected: expected.cloned(),
            replacement,
        }])
    }

    /// List all secret names together with their metadata (if any).
    /// Backends that do not support metadata return `(name, None)` pairs.
    fn list_with_metadata(&self) -> Result<Vec<(String, Option<SecretMetadata>)>> {
        let names = self.list()?;
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let meta = self.get_metadata(&name)?;
            out.push((name, meta));
        }
        Ok(out)
    }

    /// Store a secret and attach TTL metadata in one atomic operation.
    fn store_with_expiry(&self, name: &str, value: &str, days_ttl: u64) -> Result<()> {
        self.store(name, value)?;
        let meta = SecretMetadata::with_expiry(days_ttl);
        self.set_metadata(name, meta)?;
        Ok(())
    }

    /// Set a local expiry-enforcement policy without changing the credential.
    /// This deliberately leaves `rotated_at` unchanged: policy configuration is
    /// not evidence that a provider issued a successor credential.
    fn set_rotation_policy(&self, name: &str, days_ttl: u64) -> Result<()> {
        let before = self.get_metadata(name)?;
        let mut meta = before.clone().unwrap_or_default();
        meta.rotation_policy = Some(crate::metadata::RotationPolicy {
            days_ttl,
            auto_rotate: false,
        });
        // Starts a local enforcement deadline; this is not a provider TTL.
        let now = phantom_core::clock::now_unix();
        meta.expires_at = Some(now + days_ttl * 86_400);
        if self.compare_and_swap_metadata(name, before.as_ref(), Some(meta))? {
            Ok(())
        } else {
            Err(phantom_core::error::PhantomError::VaultError(
                "secret metadata changed concurrently; rotation policy was not applied".to_string(),
            ))
        }
    }

    /// Record that a vendor-provider rotation replaced this secret's value,
    /// updating `rotated_at` and recomputing `expires_at` so the secret does
    /// not stay perpetually "due" after a successful rotation.
    ///
    /// Expiry resolution order:
    /// 1. `expires_override` (e.g. GitHub installation tokens expire in 1 h);
    /// 2. the secret's existing `rotation_policy.days_ttl`;
    /// 3. when the secret previously had an `expires_at` but no policy, a
    ///    default TTL of 30 days (so expiry-driven batch rotation converges);
    /// 4. otherwise no expiry is set.
    ///
    /// Returns the `expires_at` that was persisted (if any).
    fn record_provider_rotation(
        &self,
        name: &str,
        expires_override: Option<u64>,
    ) -> Result<Option<u64>> {
        const DEFAULT_ROTATION_TTL_DAYS: u64 = 30;
        let before = self.get_metadata(name)?;
        let mut meta = before.clone().unwrap_or_default();
        let had_expiry = meta.expires_at.is_some();
        // record_rotation() stamps rotated_at and recomputes expires_at when a
        // rotation policy exists.
        meta.record_rotation();
        if let Some(exp) = expires_override {
            meta.expires_at = Some(exp);
        } else if meta.rotation_policy.is_none() && had_expiry {
            meta.expires_at =
                Some(phantom_core::clock::now_unix() + DEFAULT_ROTATION_TTL_DAYS * 86_400);
        }
        let expires_at = meta.expires_at;
        if self.compare_and_swap_metadata(name, before.as_ref(), Some(meta))? {
            Ok(expires_at)
        } else {
            Err(phantom_core::error::PhantomError::VaultError(
                "secret metadata changed concurrently; provider rotation metadata was not applied"
                    .to_string(),
            ))
        }
    }

    // ── Validation metadata ──────────────────────────────────────────────

    /// Retrieve the last validation result metadata for a secret.
    /// Returns `Default` (never_checked) if no record exists or the backend
    /// does not support validation metadata.
    fn get_validation_metadata(&self, name: &str) -> Result<ValidationMetadata> {
        let _ = name;
        Ok(ValidationMetadata::default())
    }

    /// Every stored validation record, keyed by secret name; a name with no
    /// record is absent. Callers that need the state of many secrets use this
    /// instead of one `get_validation_metadata*` call per name: file and
    /// keychain backends override it to read and authenticate their store
    /// once, and a single call also cannot mix two states if another process
    /// writes midway. The default falls back to one exact read per name.
    fn list_validation_metadata(&self) -> Result<BTreeMap<String, ValidationMetadata>> {
        let mut out = BTreeMap::new();
        for name in self.list()? {
            if let Some(meta) = self.get_validation_metadata_exact(&name)? {
                out.insert(name, meta);
            }
        }
        Ok(out)
    }

    /// Persist validation result metadata for a secret.
    /// No-op on backends that do not support metadata (graceful degradation).
    fn set_validation_metadata(&self, name: &str, meta: ValidationMetadata) -> Result<()> {
        let _ = (name, meta);
        Err(phantom_core::error::PhantomError::VaultError(
            "vault backend does not support validation metadata persistence".to_string(),
        ))
    }

    /// Retrieve the exact optional validation metadata before-image.
    fn get_validation_metadata_exact(&self, name: &str) -> Result<Option<ValidationMetadata>> {
        let metadata = self.get_validation_metadata(name)?;
        Ok((!metadata.never_checked()).then_some(metadata))
    }

    /// Atomically apply a batch of exact-before validation metadata changes.
    fn compare_and_swap_validation_metadata_batch(
        &self,
        changes: &[ValidationMetadataCas],
    ) -> Result<bool> {
        let _ = changes;
        Err(phantom_core::error::PhantomError::VaultError(
            "vault backend does not support atomic validation metadata compare-and-swap"
                .to_string(),
        ))
    }

    fn compare_and_swap_validation_metadata(
        &self,
        name: &str,
        expected: Option<&ValidationMetadata>,
        replacement: Option<ValidationMetadata>,
    ) -> Result<bool> {
        self.compare_and_swap_validation_metadata_batch(&[ValidationMetadataCas {
            name: name.to_string(),
            expected: expected.cloned(),
            replacement,
        }])
    }
}

pub(crate) fn ensure_secret_injectable(
    name: &str,
    metadata: Option<&SecretMetadata>,
) -> Result<()> {
    if metadata.is_some_and(|metadata| metadata.vault_mode.is_read_only()) {
        return Err(phantom_core::error::PhantomError::VaultError(format!(
            "secret '{name}' is read-only under its lifecycle policy; rotate or promote it before runtime injection"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::VaultMode;
    use phantom_core::clock::now_unix;
    use phantom_core::error::PhantomError;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// Minimal backend that only implements the required methods, so every
    /// assertion below exercises the trait's *default* behaviour.
    #[derive(Default)]
    struct Bare(Mutex<BTreeMap<String, String>>);

    impl VaultBackend for Bare {
        fn store(&self, name: &str, value: &str) -> Result<()> {
            self.0.lock().unwrap().insert(name.into(), value.into());
            Ok(())
        }
        fn retrieve(&self, name: &str) -> Result<Zeroizing<String>> {
            self.0
                .lock()
                .unwrap()
                .get(name)
                .map(|v| Zeroizing::new(v.clone()))
                .ok_or_else(|| PhantomError::SecretNotFound(name.to_string()))
        }
        fn delete(&self, name: &str) -> Result<()> {
            self.0.lock().unwrap().remove(name);
            Ok(())
        }
        fn list(&self) -> Result<Vec<String>> {
            Ok(self.0.lock().unwrap().keys().cloned().collect())
        }
        fn backend_name(&self) -> &str {
            "bare"
        }
    }

    /// `Bare` plus working metadata with a real compare-and-swap.
    #[derive(Default)]
    struct WithMeta {
        inner: Bare,
        meta: Mutex<BTreeMap<String, SecretMetadata>>,
        /// When set, the CAS reports a concurrent modification.
        lose_race: bool,
    }

    impl VaultBackend for WithMeta {
        fn store(&self, n: &str, v: &str) -> Result<()> {
            self.inner.store(n, v)
        }
        fn retrieve(&self, n: &str) -> Result<Zeroizing<String>> {
            self.inner.retrieve(n)
        }
        fn delete(&self, n: &str) -> Result<()> {
            self.inner.delete(n)
        }
        fn list(&self) -> Result<Vec<String>> {
            self.inner.list()
        }
        fn backend_name(&self) -> &str {
            "with-meta"
        }
        fn get_metadata(&self, n: &str) -> Result<Option<SecretMetadata>> {
            Ok(self.meta.lock().unwrap().get(n).cloned())
        }
        fn set_metadata(&self, n: &str, m: SecretMetadata) -> Result<()> {
            self.meta.lock().unwrap().insert(n.into(), m);
            Ok(())
        }
        fn compare_and_swap_metadata_batch(&self, changes: &[MetadataCas]) -> Result<bool> {
            if self.lose_race {
                return Ok(false);
            }
            let mut meta = self.meta.lock().unwrap();
            for c in changes {
                match &c.replacement {
                    Some(m) => meta.insert(c.name.clone(), m.clone()),
                    None => meta.remove(&c.name),
                };
            }
            Ok(true)
        }
    }

    fn err_text<T>(r: Result<T>) -> String {
        match r {
            Ok(_) => panic!("expected an error"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn unsupported_write_paths_fail_closed_instead_of_pretending_success() {
        let v = Bare::default();
        v.store("A", "1").unwrap();
        assert!(err_text(v.set_metadata("A", SecretMetadata::new_now())).contains("metadata"));
        assert!(
            err_text(v.compare_and_swap("A", Some("1"), Some("2"))).contains("compare-and-swap")
        );
        assert!(err_text(v.compare_and_swap_metadata("A", None, None)).contains("compare-and-swap"));
        assert!(
            err_text(v.set_validation_metadata("A", ValidationMetadata::default()))
                .contains("validation metadata")
        );
        assert!(
            err_text(v.compare_and_swap_validation_metadata("A", None, None))
                .contains("compare-and-swap")
        );
        // The value is untouched by every refused operation.
        assert_eq!(v.retrieve("A").unwrap().as_str(), "1");
    }

    #[test]
    fn read_defaults_report_no_metadata_and_never_checked() {
        let v = Bare::default();
        v.store("A", "1").unwrap();
        assert!(v.get_metadata("A").unwrap().is_none());
        assert!(v.get_validation_metadata("A").unwrap().never_checked());
        // "Exact" before-image distinguishes absent from a default record.
        assert!(v.get_validation_metadata_exact("A").unwrap().is_none());
        assert_eq!(
            v.list_with_metadata().unwrap(),
            vec![("A".to_string(), None)]
        );
    }

    #[test]
    fn exists_follows_list() {
        let v = Bare::default();
        v.store("A", "1").unwrap();
        assert!(v.exists("A").unwrap());
        assert!(!v.exists("B").unwrap());
    }

    #[test]
    fn injection_refuses_read_only_secrets_but_allows_everything_else() {
        let v = WithMeta::default();
        v.store("OPEN", "o").unwrap();
        v.store("LOCKED", "l").unwrap();
        v.set_metadata(
            "LOCKED",
            SecretMetadata {
                vault_mode: VaultMode::ReadOnly,
                ..SecretMetadata::new_now()
            },
        )
        .unwrap();
        // No metadata at all and read-write metadata both inject.
        assert_eq!(v.retrieve_for_injection("OPEN").unwrap().as_str(), "o");
        v.set_metadata("OPEN", SecretMetadata::new_now()).unwrap();
        assert_eq!(v.retrieve_for_injection("OPEN").unwrap().as_str(), "o");
        let msg = err_text(v.retrieve_for_injection("LOCKED"));
        assert!(msg.contains("read-only") && msg.contains("LOCKED"), "{msg}");
    }

    #[test]
    fn store_with_expiry_attaches_a_ttl_policy() {
        let v = WithMeta::default();
        v.store_with_expiry("A", "1", 10).unwrap();
        let m = v.get_metadata("A").unwrap().unwrap();
        assert_eq!(m.rotation_policy.unwrap().days_ttl, 10);
        let left = m.expires_at.unwrap() - now_unix();
        assert!((10 * 86_400 - 5..=10 * 86_400).contains(&left));
    }

    #[test]
    fn rotation_policy_sets_a_local_deadline_without_claiming_a_rotation() {
        let v = WithMeta::default();
        v.store("A", "1").unwrap();
        v.set_rotation_policy("A", 7).unwrap();
        let m = v.get_metadata("A").unwrap().unwrap();
        assert!(m.rotated_at.is_none(), "policy is not evidence of rotation");
        assert!(!m.rotation_policy.unwrap().auto_rotate);
        assert!(m.expires_at.unwrap() > now_unix() + 6 * 86_400);
    }

    #[test]
    fn lost_race_is_an_error_not_a_silent_success() {
        let v = WithMeta {
            lose_race: true,
            ..Default::default()
        };
        v.store("A", "1").unwrap();
        assert!(err_text(v.set_rotation_policy("A", 7)).contains("concurrently"));
        assert!(err_text(v.record_provider_rotation("A", None)).contains("concurrently"));
    }

    #[test]
    fn provider_rotation_expiry_resolution_order() {
        let v = WithMeta::default();
        for n in ["OVERRIDE", "POLICY", "LEGACY", "PLAIN"] {
            v.store(n, "x").unwrap();
        }
        // 1. explicit override wins, even over a policy.
        v.set_rotation_policy("OVERRIDE", 90).unwrap();
        let exp = now_unix() + 3600;
        assert_eq!(
            v.record_provider_rotation("OVERRIDE", Some(exp)).unwrap(),
            Some(exp)
        );
        // 2. an existing policy recomputes from its own TTL.
        v.set_rotation_policy("POLICY", 5).unwrap();
        let got = v.record_provider_rotation("POLICY", None).unwrap().unwrap();
        assert!(got >= now_unix() + 5 * 86_400 - 5 && got <= now_unix() + 5 * 86_400 + 5);
        // 3. a bare expiry without a policy converges to the 30-day default.
        v.set_metadata(
            "LEGACY",
            SecretMetadata {
                expires_at: Some(1),
                ..SecretMetadata::new_now()
            },
        )
        .unwrap();
        let got = v.record_provider_rotation("LEGACY", None).unwrap().unwrap();
        assert!(got > now_unix() + 29 * 86_400 && got <= now_unix() + 30 * 86_400);
        // 4. nothing to go on: no expiry invented.
        assert_eq!(v.record_provider_rotation("PLAIN", None).unwrap(), None);
        assert!(v
            .get_metadata("PLAIN")
            .unwrap()
            .unwrap()
            .rotated_at
            .is_some());
    }

    #[test]
    fn rotation_makes_a_read_only_secret_injectable_again() {
        let v = WithMeta::default();
        v.store("A", "1").unwrap();
        v.set_metadata(
            "A",
            SecretMetadata {
                vault_mode: VaultMode::ReadOnly,
                expires_at: Some(1),
                ..SecretMetadata::new_now()
            },
        )
        .unwrap();
        assert!(v.retrieve_for_injection("A").is_err());
        v.record_provider_rotation("A", None).unwrap();
        assert_eq!(v.retrieve_for_injection("A").unwrap().as_str(), "1");
    }

    #[test]
    fn list_with_metadata_pairs_each_name_with_its_record() {
        let v = WithMeta::default();
        v.store("A", "1").unwrap();
        v.store("B", "2").unwrap();
        v.set_metadata("B", SecretMetadata::new_now()).unwrap();
        let got = v.list_with_metadata().unwrap();
        assert_eq!(got.len(), 2);
        assert!(got[0].0 == "A" && got[0].1.is_none());
        assert!(got[1].0 == "B" && got[1].1.is_some());
    }
}
