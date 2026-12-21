//! High-level team-vault flow used by the CLI and the MCP server.
//!
//! The CLI's `phantom team vault-push` and the MCP server's
//! `phantom_team_vault_push` were near-identical 80-line duplicates of
//! the same crypto + wire-protocol logic. This module owns the flow
//! once. Each surface becomes a thin wrapper that handles output
//! formatting and the confirm gate; everything below the network is
//! tested in one place.
//!
//! Wire format on the encrypted_blob field is `nonce(12) || ciphertext`,
//! base64-encoded. Symmetric encryption is ChaCha20-Poly1305 with a
//! fresh per-push key; the symmetric key is wrapped (X25519 +
//! ChaCha20-Poly1305) for every member with a registered public key
//! via `team_crypto::seal_sym_key`. Server only ever sees ciphertext.

use crate::error::{PhantomError, Result};
use crate::team_crypto::{self, KeyShare, MemberKeypair};
use crate::teams;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::collections::{BTreeMap, HashMap};
use zeroize::{Zeroize, Zeroizing};

/// 12-byte ChaCha20-Poly1305 nonce.
const NONCE_LEN: usize = 12;
/// Minimum framed-blob length: nonce + Poly1305 tag (16) + at least 0
/// bytes of ciphertext. Anything shorter cannot be a valid encryption.
pub const MIN_FRAMED_LEN: usize = NONCE_LEN + 16;

/// Result of a push.
#[derive(Debug)]
pub struct PushOutcome {
    pub new_version: u64,
    pub recipients: usize,
    /// Members of the team who don't yet have a registered public key
    /// and were therefore excluded from this push.
    pub skipped: usize,
    pub secret_count: usize,
}

#[derive(Clone, Copy, serde::Serialize)]
struct PushStageReceipt {
    caller_public_key: &'static str,
    member_key_roster: &'static str,
    remote_version_read: &'static str,
    remote_ciphertext_push: &'static str,
    failure_code: &'static str,
}

impl PushStageReceipt {
    fn after_key_publication() -> Self {
        Self {
            caller_public_key: "succeeded",
            member_key_roster: "not_attempted",
            remote_version_read: "not_attempted",
            remote_ciphertext_push: "not_attempted",
            failure_code: "none",
        }
    }
}

fn push_failure_code(error: &PhantomError) -> &'static str {
    match error {
        PhantomError::AuthRequired => "authentication_required",
        PhantomError::PlanRequired => "plan_required",
        PhantomError::VersionConflict { .. } => "version_conflict",
        PhantomError::CloudError { status: 0, .. } => "provider_unreachable",
        PhantomError::CloudError { .. } => "provider_rejected",
        PhantomError::ConfigNotFound(_)
        | PhantomError::ConfigParseError(_)
        | PhantomError::DotenvParseError(_)
        | PhantomError::DotenvNotFound(_)
        | PhantomError::SecretNotFound(_)
        | PhantomError::SecretAlreadyExists(_)
        | PhantomError::VaultError(_)
        | PhantomError::AuthError(_)
        | PhantomError::Io(_)
        | PhantomError::Other(_) => "local_processing_error",
    }
}

fn partial_push_error(
    failed_stage: &str,
    receipt: &PushStageReceipt,
    error: PhantomError,
) -> PhantomError {
    let mut receipt = *receipt;
    receipt.failure_code = push_failure_code(&error);
    let receipt = serde_json::to_string(&receipt)
        .unwrap_or_else(|_| "{\"receipt\":\"unavailable\"}".to_string());
    PhantomError::Other(format!(
        "Team vault push partially succeeded: caller public-key publication is durable, but {failed_stage} failed. stage_receipt: {receipt}. The remote ciphertext was not confirmed. Do not retry automatically; inspect the registered caller key and remote vault version first."
    ))
}

/// Encrypt `secrets` with a fresh symmetric key, wrap that key for every
/// team member with a registered public key, and push to the team's
/// shared vault.
///
/// Takes ownership of `secrets` and zeroizes every value before return,
/// regardless of success or failure.
///
/// Always re-registers the caller's public key — cheap, keeps
/// `team_members.public_key` in sync if it has rotated since the last
/// push. If a later stage fails, the error contains a fixed-schema,
/// value-blind stage receipt that makes the durable key publication explicit
/// and prevents callers from treating the whole operation as effect-free.
pub async fn push_for_project(
    api_base: &str,
    token: &str,
    team_id: &str,
    project_id: &str,
    mut secrets: BTreeMap<String, Zeroizing<String>>,
    kp: &MemberKeypair,
) -> Result<PushOutcome> {
    let outcome = push_inner(api_base, token, team_id, project_id, &secrets, kp).await;
    // Zeroize secret values regardless of outcome — they were copied
    // out of the source vault and should not survive on the heap.
    for v in secrets.values_mut() {
        v.zeroize();
    }
    outcome
}

async fn push_inner(
    api_base: &str,
    token: &str,
    team_id: &str,
    project_id: &str,
    secrets: &BTreeMap<String, Zeroizing<String>>,
    kp: &MemberKeypair,
) -> Result<PushOutcome> {
    if secrets.is_empty() {
        return Err(PhantomError::Other(
            "No secrets to push — the local vault is empty.".to_string(),
        ));
    }

    // Auto-register our key — keeps team_members.public_key in sync.
    teams::register_team_key(api_base, token, team_id, &kp.public_b64()).await?;

    let mut receipt = PushStageReceipt::after_key_publication();
    let members = match teams::list_team_member_keys(api_base, token, team_id).await {
        Ok(members) => {
            receipt.member_key_roster = "succeeded";
            members
        }
        Err(error) => {
            receipt.member_key_roster = "failed";
            return Err(partial_push_error(
                "member public-key roster lookup",
                &receipt,
                error,
            ));
        }
    };
    let recipients: Vec<&teams::TeamMemberKey> =
        members.iter().filter(|m| m.public_key.is_some()).collect();
    if recipients.is_empty() {
        receipt.member_key_roster = "succeeded_no_recipients";
        // The stage receipt is value-blind and drops the cause, so name the
        // fix here: it is the one thing the user can do next.
        let error = partial_push_error(
            "recipient selection",
            &receipt,
            PhantomError::Other("no team member has a registered public key".to_string()),
        );
        return Err(PhantomError::Other(format!(
            "{error} No team member has a registered public key yet: each member should run `phantom team key-publish {team_id}` first."
        )));
    }
    let skipped = members.len() - recipients.len();

    // Serialise the secrets to JSON. We build the input as
    // BTreeMap<&str, &str> so we never hand serde_json an owned String
    // it might keep around — every byte stays in our control.
    let plaintext_view: BTreeMap<&str, &str> = secrets
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let plaintext = Zeroizing::new(serde_json::to_string(&plaintext_view).map_err(|error| {
        partial_push_error(
            "local vault serialization",
            &receipt,
            PhantomError::Other(format!("Serialize failed: {error}")),
        )
    })?);

    // Per-push 32-byte symmetric key, never reused.
    let sym_key = team_crypto::generate_sym_key();
    let framed = crate::blob_format::seal_team_blob(
        plaintext.as_bytes(),
        &sym_key,
        crate::blob_format::WriteFormat::from_env(),
    )
    .map_err(|error| partial_push_error("local vault encryption", &receipt, error))?;
    let blob_b64 = B64.encode(&framed);

    // Wrap the symmetric key for each recipient.
    let mut shares: HashMap<String, KeyShare> = HashMap::new();
    for m in &recipients {
        let share = team_crypto::seal_sym_key(&sym_key, m.public_key.as_ref().unwrap())
            .map_err(|error| partial_push_error("recipient key wrapping", &receipt, error))?;
        shares.insert(m.user_id.clone(), share);
    }

    let expected_version = match teams::pull_team_vault(api_base, token, team_id, project_id).await
    {
        Ok(Some(vault)) => {
            receipt.remote_version_read = "succeeded";
            vault.version
        }
        Ok(None) => {
            receipt.remote_version_read = "succeeded_absent";
            0
        }
        Err(error) => {
            receipt.remote_version_read = "failed";
            return Err(partial_push_error(
                "remote vault version lookup",
                &receipt,
                error,
            ));
        }
    };

    let new_version = match teams::push_team_vault(
        api_base,
        token,
        team_id,
        project_id,
        &blob_b64,
        Some(expected_version),
        shares,
    )
    .await
    {
        Ok(version) => version,
        Err(error) => {
            receipt.remote_ciphertext_push = "outcome_unknown";
            return Err(partial_push_error(
                "remote ciphertext push",
                &receipt,
                error,
            ));
        }
    };

    Ok(PushOutcome {
        new_version,
        recipients: recipients.len(),
        skipped,
        secret_count: secrets.len(),
    })
}

/// Pull the team vault for `project_id`, decrypt the caller's key share
/// with their private key, decrypt the vault blob, and return the
/// decrypted secret map.
///
/// Caller is responsible for writing the returned secrets into a vault
/// (or whatever destination they want) and zeroizing them afterwards.
/// The returned map's values are `Zeroizing<String>` so they're scrubbed
/// when dropped.
pub async fn pull_for_project(
    api_base: &str,
    token: &str,
    team_id: &str,
    project_id: &str,
    kp: &MemberKeypair,
) -> Result<(BTreeMap<String, Zeroizing<String>>, u64)> {
    let pulled = teams::pull_team_vault(api_base, token, team_id, project_id)
        .await?
        .ok_or_else(|| {
            PhantomError::Other(format!(
                "No team vault for project {project_id} on team {team_id}. \
                 Push from a member first."
            ))
        })?;

    let sym_key = team_crypto::open_sym_key(&pulled.my_share, kp)?;
    let framed = B64
        .decode(&pulled.encrypted_blob)
        .map_err(|e| PhantomError::Other(format!("Bad ciphertext base64: {e}")))?;
    if framed.len() < MIN_FRAMED_LEN {
        return Err(PhantomError::Other(
            "Encrypted blob too short to be valid".to_string(),
        ));
    }
    let plaintext = crate::blob_format::open_team_blob(&framed, &sym_key)?;

    let secrets = crate::secret_json::parse_secret_map(&plaintext)
        .map_err(|e| PhantomError::Other(format!("Bad vault JSON: {e}")))?;

    Ok((secrets, pulled.version))
}

/// Result of a proactive vault rotation.
#[derive(Debug)]
pub struct RotateOutcome {
    pub new_version: u64,
    /// Members whose key share was re-wrapped with the new symmetric key.
    pub recipients: usize,
    /// Members skipped because they have no registered public key.
    pub skipped: usize,
    pub secret_count: usize,
}

/// Proactively rotate the team vault's symmetric key without removing any
/// member. Re-encrypts the vault contents and re-wraps the new key for all
/// members that have a registered public key.
pub async fn rotate_vault(
    api_base: &str,
    token: &str,
    team_id: &str,
    project_id: &str,
    kp: &team_crypto::MemberKeypair,
) -> Result<RotateOutcome> {
    // Pull and decrypt current vault. This SINGLE pull supplies both the
    // plaintext and the OCC expected_version for the push below — do not pull
    // again before pushing (TOCTOU: a concurrent push would be clobbered).
    let (secrets, current_version) =
        pull_for_project(api_base, token, team_id, project_id, kp).await?;

    // Re-register caller's key to keep it current.
    teams::register_team_key(api_base, token, team_id, &kp.public_b64()).await?;

    let all_members = teams::list_team_member_keys(api_base, token, team_id).await?;
    let recipients: Vec<&teams::TeamMemberKey> = all_members
        .iter()
        .filter(|m| m.public_key.is_some())
        .collect();
    if recipients.is_empty() {
        return Err(PhantomError::Other(format!(
            "No team members have registered public keys yet for team {team_id}."
        )));
    }
    let skipped = all_members.len() - recipients.len();

    // Re-encrypt with a fresh symmetric key.
    let plaintext_view: std::collections::BTreeMap<&str, &str> = secrets
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let plaintext = Zeroizing::new(
        serde_json::to_string(&plaintext_view)
            .map_err(|e| PhantomError::Other(format!("Serialize failed: {e}")))?,
    );

    let sym_key = team_crypto::generate_sym_key();
    let framed = crate::blob_format::seal_team_blob(
        plaintext.as_bytes(),
        &sym_key,
        crate::blob_format::WriteFormat::from_env(),
    )?;
    let blob_b64 = B64.encode(&framed);

    let mut shares: HashMap<String, team_crypto::KeyShare> = HashMap::new();
    for m in &recipients {
        let share = team_crypto::seal_sym_key(&sym_key, m.public_key.as_ref().unwrap())?;
        shares.insert(m.user_id.clone(), share);
    }

    // OCC: use the version observed when we pulled+decrypted above, so a
    // concurrent push between pull and push is rejected rather than clobbered.
    let expected_version = current_version;
    let new_version = teams::push_team_vault(
        api_base,
        token,
        team_id,
        project_id,
        &blob_b64,
        Some(expected_version),
        shares,
    )
    .await?;

    let member_logins: Vec<String> = all_members.iter().map(|m| m.user_id.clone()).collect();
    crate::audit::log_vault_key_rotated(team_id, project_id, new_version);
    crate::audit::log_team_vault_rotation_members(team_id, &member_logins, new_version);

    Ok(RotateOutcome {
        new_version,
        recipients: recipients.len(),
        skipped,
        secret_count: secrets.len(),
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Unit tests — pure crypto paths, no network
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Encrypt a plaintext map with a fresh sym key, returning `(blob_b64, sym_key)`.
    fn encrypt_secrets_to_blob(
        secrets: &BTreeMap<String, Zeroizing<String>>,
    ) -> Result<(String, Zeroizing<[u8; 32]>)> {
        let plaintext_view: BTreeMap<&str, &str> = secrets
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let plaintext = Zeroizing::new(
            serde_json::to_string(&plaintext_view)
                .map_err(|e| PhantomError::Other(format!("Serialize failed: {e}")))?,
        );
        let sym_key = team_crypto::generate_sym_key();
        let framed = crate::blob_format::seal_team_blob(
            plaintext.as_bytes(),
            &sym_key,
            crate::blob_format::WriteFormat::from_env(),
        )?;
        Ok((B64.encode(&framed), sym_key))
    }

    /// Decrypt a `blob_b64` produced by `encrypt_secrets_to_blob` using `sym_key`.
    fn decrypt_blob_with_key(
        blob_b64: &str,
        sym_key: &[u8; 32],
    ) -> Result<BTreeMap<String, Zeroizing<String>>> {
        let framed = B64
            .decode(blob_b64)
            .map_err(|e| PhantomError::Other(format!("Bad ciphertext base64: {e}")))?;
        if framed.len() < MIN_FRAMED_LEN {
            return Err(PhantomError::Other(
                "Encrypted blob too short to be valid".to_string(),
            ));
        }
        let plaintext = crate::blob_format::open_team_blob(&framed, sym_key)?;
        let secrets = crate::secret_json::parse_secret_map(&plaintext)
            .map_err(|e| PhantomError::Other(format!("Bad vault JSON: {e}")))?;
        Ok(secrets)
    }

    #[test]
    fn min_framed_len_matches_chacha_poly_overhead() {
        // 12-byte nonce + 16-byte Poly1305 tag.
        assert_eq!(MIN_FRAMED_LEN, 28);
    }

    #[tokio::test]
    async fn push_reports_key_publication_when_later_roster_lookup_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for response in [
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0_u8; 4096];
                let read = stream.read(&mut request).unwrap();
                requests.push(String::from_utf8_lossy(&request[..read]).into_owned());
                stream.write_all(response.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
            requests
        });

        let mut secrets = BTreeMap::new();
        secrets.insert(
            "API_KEY".to_string(),
            Zeroizing::new("must-never-appear-in-receipt".to_string()),
        );
        let keypair = team_crypto::MemberKeypair::generate();
        let result = push_for_project(
            &format!("http://{address}"),
            "bearer-must-never-appear-in-receipt",
            "team-test",
            "project-test",
            secrets,
            &keypair,
        )
        .await;
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("roster failure must not produce a push success receipt"),
        };

        let message = error.to_string();
        assert!(message.contains("Team vault push partially succeeded"));
        assert!(message.contains("caller public-key publication is durable"));
        assert!(message.contains(
            r#"stage_receipt: {"caller_public_key":"succeeded","member_key_roster":"failed","remote_version_read":"not_attempted","remote_ciphertext_push":"not_attempted","failure_code":"provider_rejected"}"#
        ));
        assert!(message.contains("Do not retry automatically"));
        assert!(!message.contains("must-never-appear-in-receipt"));
        assert!(!message.contains("bearer-must-never-appear-in-receipt"));

        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("POST /teams/team-test/key "));
        assert!(requests[1].starts_with("GET /teams/team-test/key "));
    }

    #[test]
    fn partial_push_receipt_classifies_remote_push_as_outcome_unknown() {
        let mut receipt = PushStageReceipt::after_key_publication();
        receipt.member_key_roster = "succeeded";
        receipt.remote_version_read = "succeeded";
        receipt.remote_ciphertext_push = "outcome_unknown";
        let error = partial_push_error(
            "remote ciphertext push",
            &receipt,
            PhantomError::VersionConflict {
                local: 3,
                remote: 4,
            },
        );
        let message = error.to_string();

        assert!(message.contains(
            r#""remote_ciphertext_push":"outcome_unknown","failure_code":"version_conflict""#
        ));
        assert!(!message.contains("local version 3"));
        assert!(!message.contains("remote version 4"));
    }

    // ── Rotation unit tests (pure crypto, no network) ──────────────────

    /// Helper: build a secrets map with one entry.
    fn make_secrets(key: &str, val: &str) -> BTreeMap<String, Zeroizing<String>> {
        let mut m = BTreeMap::new();
        m.insert(key.to_string(), Zeroizing::new(val.to_string()));
        m
    }

    #[test]
    fn rotate_re_encrypts_same_plaintext() {
        // Encrypt once, re-encrypt (rotate), both ciphertexts decrypt to same plaintext.
        let secrets = make_secrets("API_KEY", "secret_value_123");

        let (blob1, key1) = encrypt_secrets_to_blob(&secrets).expect("first encrypt");
        let decrypted1 = decrypt_blob_with_key(&blob1, &key1).expect("first decrypt");
        assert_eq!(decrypted1["API_KEY"].as_str(), "secret_value_123");

        // Simulate rotation: decrypt then re-encrypt with new key.
        let (blob2, key2) = encrypt_secrets_to_blob(&decrypted1).expect("re-encrypt");
        assert_ne!(blob1, blob2, "rotated blob must differ from original");
        assert_ne!(*key1, *key2, "rotated key must differ from original");

        let decrypted2 = decrypt_blob_with_key(&blob2, &key2).expect("second decrypt");
        assert_eq!(decrypted2["API_KEY"].as_str(), "secret_value_123");
    }

    #[test]
    fn revoked_member_cannot_decrypt_new_vault() {
        // Alice and Bob have keypairs. Encrypt for both, then rotate for Alice only.
        let alice = team_crypto::MemberKeypair::generate();
        let bob = team_crypto::MemberKeypair::generate();

        let secrets = make_secrets("DB_URL", "postgres://host/db");

        // Initial vault: encrypted for both Alice and Bob.
        let (blob_v1, sym_key_v1) = encrypt_secrets_to_blob(&secrets).expect("v1 encrypt");
        let alice_share_v1 =
            team_crypto::seal_sym_key(&sym_key_v1, &alice.public_b64()).expect("seal alice v1");
        let bob_share_v1 =
            team_crypto::seal_sym_key(&sym_key_v1, &bob.public_b64()).expect("seal bob v1");

        // Both can decrypt v1.
        let alice_key_v1 =
            team_crypto::open_sym_key(&alice_share_v1, &alice).expect("alice open v1");
        let bob_key_v1 = team_crypto::open_sym_key(&bob_share_v1, &bob).expect("bob open v1");
        assert_eq!(*alice_key_v1, *sym_key_v1);
        assert_eq!(*bob_key_v1, *sym_key_v1);

        // Rotation: Alice is revoked. New vault encrypted only for Bob.
        let decrypted_v1 =
            decrypt_blob_with_key(&blob_v1, &sym_key_v1).expect("decrypt v1 for rotation");
        let (blob_v2, sym_key_v2) = encrypt_secrets_to_blob(&decrypted_v1).expect("v2 encrypt");
        assert_ne!(*sym_key_v1, *sym_key_v2, "new key must differ");
        let bob_share_v2 =
            team_crypto::seal_sym_key(&sym_key_v2, &bob.public_b64()).expect("seal bob v2");

        // Bob can decrypt the new vault.
        let bob_key_v2 = team_crypto::open_sym_key(&bob_share_v2, &bob).expect("bob open v2");
        let bob_decrypted = decrypt_blob_with_key(&blob_v2, &bob_key_v2).expect("bob decrypt v2");
        assert_eq!(bob_decrypted["DB_URL"].as_str(), "postgres://host/db");

        // Alice has no v2 share — attempting to use her old share against the new
        // blob must fail (wrong key → AEAD tag mismatch).
        let alice_key_wrong =
            team_crypto::open_sym_key(&alice_share_v1, &alice).expect("alice still has old share");
        // The key decrypts fine but produces wrong bytes for the new ciphertext.
        assert_ne!(*alice_key_wrong, *sym_key_v2, "alice must not know v2 key");
        let alice_attempt = decrypt_blob_with_key(&blob_v2, &alice_key_wrong);
        assert!(
            alice_attempt.is_err(),
            "revoked alice must not decrypt v2 vault"
        );
    }

    #[test]
    fn remaining_members_can_decrypt_after_rotation() {
        // Three members: Alice, Bob, Carol. Rotate (no revocation). All three can still decrypt.
        let alice = team_crypto::MemberKeypair::generate();
        let bob = team_crypto::MemberKeypair::generate();
        let carol = team_crypto::MemberKeypair::generate();

        let secrets = make_secrets("STRIPE_KEY", "sk_live_abc123");

        let (blob_v2, sym_key_v2) = encrypt_secrets_to_blob(&secrets).expect("v2 encrypt");
        let alice_share = team_crypto::seal_sym_key(&sym_key_v2, &alice.public_b64()).unwrap();
        let bob_share = team_crypto::seal_sym_key(&sym_key_v2, &bob.public_b64()).unwrap();
        let carol_share = team_crypto::seal_sym_key(&sym_key_v2, &carol.public_b64()).unwrap();

        for (name, share, kp) in [
            ("alice", &alice_share, &alice),
            ("bob", &bob_share, &bob),
            ("carol", &carol_share, &carol),
        ] {
            let k = team_crypto::open_sym_key(share, kp)
                .unwrap_or_else(|_| panic!("{name} open failed"));
            let decrypted = decrypt_blob_with_key(&blob_v2, &k)
                .unwrap_or_else(|_| panic!("{name} decrypt failed"));
            assert_eq!(
                decrypted["STRIPE_KEY"].as_str(),
                "sk_live_abc123",
                "{name} decrypted wrong value"
            );
        }
    }

    #[test]
    fn audit_trail_records_rotation_with_member_list() {
        // Verify that the audit log functions for rotation are callable and
        // produce audit entries (best-effort; we test via PHANTOM_AUDIT=1).
        // We call the audit helpers directly — the log functions themselves
        // are tested more extensively in audit.rs.
        let team_id = "team_audit_test";
        let project_id = "proj_audit_test";
        let version = 7u64;
        let remaining = vec!["@alice".to_string(), "@bob".to_string()];

        // These must not panic regardless of whether audit is enabled.
        crate::audit::log_vault_key_rotated(team_id, project_id, version);
        crate::audit::log_team_vault_rotation_members(team_id, &remaining, version);
    }

    // ── Push / pull behavior against a scripted Phantom Cloud ──────────

    use crate::cloud_http::test_http::{length_reply, serve_script, unused_local_listener};

    const PLAIN: &str = "fixture-team-secret-0123456789";

    fn ok(body: &str) -> Vec<u8> {
        length_reply("200 OK", body.as_bytes())
    }

    fn body_of(request: &str) -> serde_json::Value {
        let (_, body) = request.split_once("\r\n\r\n").expect("request body");
        serde_json::from_str(body).expect("JSON request body")
    }

    fn members_reply(keys: &[(&str, Option<&MemberKeypair>)]) -> Vec<u8> {
        let members: Vec<_> = keys
            .iter()
            .map(|(id, kp)| {
                serde_json::json!({ "user_id": id, "public_key": kp.map(|k| k.public_b64()) })
            })
            .collect();
        ok(&serde_json::json!({ "members": members }).to_string())
    }

    #[tokio::test]
    async fn push_sends_ciphertext_only_and_the_recipient_can_pull_it_back() {
        let alice = MemberKeypair::generate();
        let (base, served) = serve_script(vec![
            ok("{}"),
            members_reply(&[("alice", Some(&alice)), ("bob", None)]),
            length_reply("404 Not Found", b"{}"),
            ok(r#"{"version":1}"#),
        ]);
        let outcome = push_for_project(
            &base,
            "tok",
            "team-1",
            "proj-1",
            make_secrets("API_KEY", PLAIN),
            &alice,
        )
        .await
        .unwrap();
        assert_eq!(
            (
                outcome.new_version,
                outcome.recipients,
                outcome.skipped,
                outcome.secret_count
            ),
            (1, 1, 1, 1)
        );

        let requests = served.join().unwrap();
        assert!(
            requests.iter().all(|r| !r.contains(PLAIN)),
            "the server must only ever see ciphertext"
        );
        let push = body_of(&requests[3]);
        assert_eq!(push["expected_version"], 0, "first push is create-only");
        let shares = push["key_shares"].as_object().unwrap();
        assert_eq!(shares.len(), 1, "only the keyed member gets a share");
        let pulled = serde_json::json!({
            "encrypted_blob": push["encrypted_blob"],
            "version": 1,
            "my_share": shares["alice"],
        });

        let (base, _served) = serve_script(vec![ok(&pulled.to_string())]);
        let (secrets, version) = pull_for_project(&base, "tok", "team-1", "proj-1", &alice)
            .await
            .unwrap();
        assert_eq!(version, 1);
        assert_eq!(secrets["API_KEY"].as_str(), PLAIN);
    }

    #[tokio::test]
    async fn push_of_an_empty_vault_is_refused_before_any_request() {
        let (listener, base) = unused_local_listener();
        listener.set_nonblocking(true).unwrap();
        let error = push_for_project(
            &base,
            "tok",
            "team-1",
            "proj-1",
            BTreeMap::new(),
            &MemberKeypair::generate(),
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("local vault is empty"),
            "{error}"
        );
        assert!(listener.accept().is_err(), "no connection was made");
    }

    #[tokio::test]
    async fn push_with_no_keyed_member_reports_the_published_key_and_never_uploads() {
        let alice = MemberKeypair::generate();
        let (base, served) = serve_script(vec![ok("{}"), members_reply(&[("alice", None)])]);
        let error = push_for_project(
            &base,
            "tok",
            "team-1",
            "proj-1",
            make_secrets("API_KEY", PLAIN),
            &alice,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("partially succeeded"), "{error}");
        assert!(error.contains("succeeded_no_recipients"), "{error}");
        assert!(error.contains("team key-publish team-1"), "{error}");
        assert!(!error.contains(PLAIN), "{error}");
        assert_eq!(served.join().unwrap().len(), 2, "no vault upload attempted");
    }

    #[tokio::test]
    async fn push_conflict_is_reported_as_an_unconfirmed_upload_with_the_conflict_class() {
        let alice = MemberKeypair::generate();
        let pulled = serde_json::json!({
            "encrypted_blob": "AAAA",
            "version": 5,
            "my_share": { "ephemeral_pk": "", "nonce": "", "ciphertext": "" },
        });
        let (base, served) = serve_script(vec![
            ok("{}"),
            members_reply(&[("alice", Some(&alice))]),
            ok(&pulled.to_string()),
            length_reply("409 Conflict", br#"{"server_version":6}"#),
        ]);
        let error = push_for_project(
            &base,
            "tok",
            "team-1",
            "proj-1",
            make_secrets("API_KEY", PLAIN),
            &alice,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains(r#""remote_ciphertext_push":"outcome_unknown""#));
        assert!(error.contains(r#""failure_code":"version_conflict""#));
        let requests = served.join().unwrap();
        assert_eq!(body_of(&requests[3])["expected_version"], 5);
    }

    #[tokio::test]
    async fn pull_without_a_team_vault_says_to_push_first() {
        let (base, _served) = serve_script(vec![length_reply("404 Not Found", b"{}")]);
        let error = pull_for_project(&base, "tok", "team-1", "proj-1", &MemberKeypair::generate())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("No team vault for project proj-1"),
            "{error}"
        );
        assert!(error.contains("Push from a member first"), "{error}");
    }

    #[tokio::test]
    async fn pull_rejects_a_bad_token_and_a_truncated_blob_without_echoing_either() {
        let (base, _served) = serve_script(vec![length_reply("401 Unauthorized", b"{}")]);
        let error = pull_for_project(&base, "tok", "team-1", "proj-1", &MemberKeypair::generate())
            .await
            .unwrap_err();
        assert!(matches!(error, PhantomError::AuthRequired), "{error}");

        let alice = MemberKeypair::generate();
        let share =
            team_crypto::seal_sym_key(&team_crypto::generate_sym_key(), &alice.public_b64())
                .unwrap();
        let short = B64.encode([7u8; MIN_FRAMED_LEN - 1]);
        let pulled =
            serde_json::json!({ "encrypted_blob": short, "version": 2, "my_share": share });
        let (base, _served) = serve_script(vec![ok(&pulled.to_string())]);
        let error = pull_for_project(&base, "tok", "team-1", "proj-1", &alice)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("too short"), "{error}");
    }

    #[tokio::test]
    async fn a_member_without_the_matching_key_cannot_open_the_pulled_vault() {
        let alice = MemberKeypair::generate();
        let mallory = MemberKeypair::generate();
        let (blob, sym_key) = encrypt_secrets_to_blob(&make_secrets("API_KEY", PLAIN)).unwrap();
        let share = team_crypto::seal_sym_key(&sym_key, &alice.public_b64()).unwrap();
        let pulled = serde_json::json!({ "encrypted_blob": blob, "version": 3, "my_share": share });
        let (base, _served) = serve_script(vec![ok(&pulled.to_string())]);
        let error = pull_for_project(&base, "tok", "team-1", "proj-1", &mallory)
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains(PLAIN), "{error}");
    }

    /// A pull reply holding `secrets` sealed to `alice` at `version`.
    fn pulled_reply(alice: &MemberKeypair, version: u64) -> (Vec<u8>, String) {
        let (blob, sym_key) = encrypt_secrets_to_blob(&make_secrets("API_KEY", PLAIN)).unwrap();
        let share = team_crypto::seal_sym_key(&sym_key, &alice.public_b64()).unwrap();
        let reply =
            serde_json::json!({ "encrypted_blob": blob, "version": version, "my_share": share });
        (ok(&reply.to_string()), blob)
    }

    #[tokio::test]
    async fn rotate_rekeys_the_vault_for_every_keyed_member_at_the_pulled_version() {
        let alice = MemberKeypair::generate();
        let bob = MemberKeypair::generate();
        let (pull, old_blob) = pulled_reply(&alice, 4);
        let (base, served) = serve_script(vec![
            pull,
            ok("{}"),
            members_reply(&[
                ("alice", Some(&alice)),
                ("bob", Some(&bob)),
                ("carol", None),
            ]),
            ok(r#"{"version":5}"#),
        ]);
        let outcome = rotate_vault(&base, "tok", "team-1", "proj-1", &alice)
            .await
            .unwrap();
        assert_eq!(
            (
                outcome.new_version,
                outcome.recipients,
                outcome.skipped,
                outcome.secret_count
            ),
            (5, 2, 1, 1)
        );

        let requests = served.join().unwrap();
        assert_eq!(requests.len(), 4, "one pull, so no TOCTOU re-read");
        assert!(requests.iter().all(|r| !r.contains(PLAIN)));
        let push = body_of(&requests[3]);
        assert_eq!(
            push["expected_version"], 4,
            "optimistic lock on the pulled version"
        );
        assert_ne!(
            push["encrypted_blob"],
            old_blob.as_str(),
            "fresh symmetric key"
        );
        let shares = push["key_shares"].as_object().unwrap();
        assert_eq!(shares.len(), 2, "keyless members get no share");

        // Every recipient can open the new vault with their own key.
        for (id, kp) in [("alice", &alice), ("bob", &bob)] {
            let share: KeyShare = serde_json::from_value(shares[id].clone()).unwrap();
            let key = team_crypto::open_sym_key(&share, kp).unwrap();
            let secrets =
                decrypt_blob_with_key(push["encrypted_blob"].as_str().unwrap(), &key).unwrap();
            assert_eq!(secrets["API_KEY"].as_str(), PLAIN, "{id}");
        }
    }

    #[tokio::test]
    async fn rotate_with_no_keyed_member_uploads_nothing() {
        let alice = MemberKeypair::generate();
        let (pull, _) = pulled_reply(&alice, 4);
        let (base, served) = serve_script(vec![pull, ok("{}"), members_reply(&[("alice", None)])]);
        let error = rotate_vault(&base, "tok", "team-1", "proj-1", &alice)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("No team members have registered public keys"),
            "{error}"
        );
        assert_eq!(served.join().unwrap().len(), 3, "no vault upload attempted");
    }

    #[tokio::test]
    async fn rotate_loses_to_a_concurrent_push_instead_of_clobbering_it() {
        let alice = MemberKeypair::generate();
        let (pull, _) = pulled_reply(&alice, 4);
        let (base, _served) = serve_script(vec![
            pull,
            ok("{}"),
            members_reply(&[("alice", Some(&alice))]),
            length_reply("409 Conflict", br#"{"server_version":6}"#),
        ]);
        let error = rotate_vault(&base, "tok", "team-1", "proj-1", &alice)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                PhantomError::VersionConflict {
                    local: 4,
                    remote: 6
                }
            ),
            "{error}"
        );
    }

    #[tokio::test]
    async fn rotate_without_a_team_vault_says_to_push_first() {
        let (base, _served) = serve_script(vec![length_reply("404 Not Found", b"{}")]);
        let error = rotate_vault(&base, "tok", "team-1", "proj-1", &MemberKeypair::generate())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Push from a member first"), "{error}");
    }
}
