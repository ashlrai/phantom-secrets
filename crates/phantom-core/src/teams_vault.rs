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

    let (blob_b64, shares) = seal_for_recipients(secrets, &recipients)
        .map_err(|error| partial_push_error("local vault encryption", &receipt, error))?;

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

/// Encrypt `secrets` under a fresh per-push symmetric key and wrap that key
/// for each recipient. Returns the base64 blob and the shares by user_id.
/// The JSON input is built from borrowed `&str` pairs so no owned copy of a
/// value is handed to serde, and the serialized plaintext is zeroized.
fn seal_for_recipients(
    secrets: &BTreeMap<String, Zeroizing<String>>,
    recipients: &[&teams::TeamMemberKey],
) -> Result<(String, HashMap<String, KeyShare>)> {
    let plaintext_view: BTreeMap<&str, &str> = secrets
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let plaintext = Zeroizing::new(
        serde_json::to_string(&plaintext_view)
            .map_err(|error| PhantomError::Other(format!("Serialize failed: {error}")))?,
    );
    // Per-push 32-byte symmetric key, never reused.
    let sym_key = team_crypto::generate_sym_key();
    let framed = crate::blob_format::seal_team_blob(
        plaintext.as_bytes(),
        &sym_key,
        crate::blob_format::WriteFormat::from_env(),
    )?;
    let mut shares = HashMap::new();
    for member in recipients {
        // Recipients are pre-filtered to members with a registered key.
        let Some(public_key) = member.public_key.as_deref() else {
            continue;
        };
        shares.insert(
            member.user_id.clone(),
            team_crypto::seal_sym_key(&sym_key, public_key)?,
        );
    }
    Ok((B64.encode(&framed), shares))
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
    let (blob_b64, shares) = seal_for_recipients(&secrets, &recipients)?;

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
// Tests: push/pull/rotate against an in-memory team server
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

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

    // ── Push / pull / rotate against an in-memory team server ──────────
    //
    // `FakeTeam` answers the four routes these flows use the way
    // apps/web/src/app/api/v1/teams/[team_id]/{key,vaults/[project_id]}
    // does: 404 for no vault, 412 for a member without a share, 409 with
    // `server_version` on a stale `expected_version`, and 400 unless the
    // key shares cover exactly the members with a registered key. The
    // bearer token is the caller's user_id.

    use crate::cloud_http::test_http::{length_reply, read_request, unused_local_listener};
    use serde_json::{json, Value};
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    const TEAM: &str = "team-1";
    const PROJECT: &str = "proj-1";

    struct StoredVault {
        blob: String,
        version: u64,
        shares: serde_json::Map<String, Value>,
    }

    #[derive(Default)]
    struct FakeTeam {
        /// Roster in join order: user_id and registered public key.
        members: Vec<(String, Option<String>)>,
        vault: Option<StoredVault>,
        /// Every push body the server received, accepted or not.
        pushes: Vec<Value>,
        /// Stand-in for another member's push landing between a pull and
        /// the push that follows it.
        bump_after_next_pull: bool,
    }

    impl FakeTeam {
        fn with_members(members: &[(&str, Option<&MemberKeypair>)]) -> Self {
            Self {
                members: members
                    .iter()
                    .map(|(id, kp)| (id.to_string(), kp.map(|kp| kp.public_b64())))
                    .collect(),
                ..Self::default()
            }
        }

        fn route(&mut self, request: &str) -> (&'static str, Value) {
            let mut line = request.lines().next().unwrap_or("").split(' ');
            let (method, path) = (line.next().unwrap_or(""), line.next().unwrap_or(""));
            let user = request
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    let value = value.trim();
                    (name.eq_ignore_ascii_case("authorization"))
                        .then(|| value.strip_prefix("Bearer ").map(str::to_string))?
                })
                .unwrap_or_default();
            let body: Value = request
                .split_once("\r\n\r\n")
                .and_then(|(_, b)| serde_json::from_str(b).ok())
                .unwrap_or(Value::Null);
            let key_path = format!("/teams/{TEAM}/key");
            let vault_path = format!("/teams/{TEAM}/vaults/{PROJECT}");

            if path == key_path && method == "POST" {
                let Some(member) = self.members.iter_mut().find(|(id, _)| *id == user) else {
                    return ("403 Forbidden", json!({ "error": "not_a_member" }));
                };
                member.1 = body["public_key"].as_str().map(str::to_string);
                return ("200 OK", json!({}));
            }
            if path == key_path && method == "GET" {
                let members: Vec<Value> = self
                    .members
                    .iter()
                    .map(|(id, key)| json!({ "user_id": id, "public_key": key }))
                    .collect();
                return ("200 OK", json!({ "members": members }));
            }
            if path == vault_path && method == "GET" {
                let Some(vault) = self.vault.as_mut() else {
                    return ("404 Not Found", json!({ "error": "vault not found" }));
                };
                let Some(share) = vault.shares.get(&user).cloned() else {
                    return ("412 Precondition Failed", json!({ "error": "no_share" }));
                };
                let reply = json!({
                    "encrypted_blob": vault.blob,
                    "version": vault.version,
                    "my_share": share,
                });
                if std::mem::take(&mut self.bump_after_next_pull) {
                    vault.version += 1;
                }
                return ("200 OK", reply);
            }
            if path == vault_path && method == "POST" {
                self.pushes.push(body.clone());
                let current = self.vault.as_ref().map_or(0, |v| v.version);
                if body["expected_version"].as_u64() != Some(current) {
                    return (
                        "409 Conflict",
                        json!({ "error": "version_conflict", "server_version": current }),
                    );
                }
                let shares = body["key_shares"].as_object().cloned().unwrap_or_default();
                let keyed: BTreeSet<&str> = self
                    .members
                    .iter()
                    .filter(|(_, key)| key.is_some())
                    .map(|(id, _)| id.as_str())
                    .collect();
                if shares.keys().map(String::as_str).collect::<BTreeSet<_>>() != keyed {
                    return (
                        "400 Bad Request",
                        json!({ "error": "wrappedKeys mismatch" }),
                    );
                }
                let version = current + 1;
                self.vault = Some(StoredVault {
                    blob: body["encrypted_blob"].as_str().unwrap_or("").to_string(),
                    version,
                    shares,
                });
                return ("200 OK", json!({ "version": version }));
            }
            ("404 Not Found", json!({ "error": "no route" }))
        }
    }

    /// Serve `team` on a loopback port until the test process exits.
    fn serve(team: FakeTeam) -> (String, Arc<Mutex<FakeTeam>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(team));
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let request = read_request(&mut stream);
                let (status, body) = shared.lock().unwrap().route(&request);
                let _ = stream.write_all(&length_reply(status, body.to_string().as_bytes()));
            }
        });
        (base, state)
    }

    fn secrets(pairs: &[(&str, &str)]) -> BTreeMap<String, Zeroizing<String>> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())))
            .collect()
    }

    fn plain(map: &BTreeMap<String, Zeroizing<String>>) -> BTreeMap<String, String> {
        map.iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect()
    }

    fn cloud_status(error: PhantomError) -> u16 {
        match error {
            PhantomError::CloudError { status, .. } => status,
            other => panic!("expected a cloud error, got {other}"),
        }
    }

    #[tokio::test]
    async fn pushed_vault_pulls_back_for_every_keyed_member_and_only_them() {
        let alice = MemberKeypair::generate();
        let bob = MemberKeypair::generate();
        // Alice has not registered yet: push registers her first.
        let (base, team) = serve(FakeTeam::with_members(&[
            ("alice", None),
            ("bob", Some(&bob)),
            ("carol", None),
        ]));
        let pairs = [("API_KEY", "value-one"), ("DB_URL", "value-two")];

        let outcome = push_for_project(&base, "alice", TEAM, PROJECT, secrets(&pairs), &alice)
            .await
            .unwrap();
        assert_eq!(outcome.new_version, 1);
        assert_eq!(outcome.recipients, 2);
        assert_eq!(outcome.skipped, 1, "carol has no key");
        assert_eq!(outcome.secret_count, 2);

        {
            let team = team.lock().unwrap();
            assert_eq!(team.members[0].1, Some(alice.public_b64()));
            assert_eq!(team.pushes[0]["expected_version"], 0, "create-only version");
            let blob = team.pushes[0]["encrypted_blob"].as_str().unwrap();
            assert!(!blob.contains("value-one"));
            let framed = B64.decode(blob).unwrap();
            assert!(!String::from_utf8_lossy(&framed).contains("value-one"));
        }

        let want = plain(&secrets(&pairs));
        for (who, kp) in [("alice", &alice), ("bob", &bob)] {
            let (pulled, version) = pull_for_project(&base, who, TEAM, PROJECT, kp)
                .await
                .unwrap();
            assert_eq!(plain(&pulled), want, "{who}");
            assert_eq!(version, 1);
        }

        // A member left out of the shares gets the server's refusal.
        let carol = MemberKeypair::generate();
        let error = pull_for_project(&base, "carol", TEAM, PROJECT, &carol)
            .await
            .err()
            .unwrap();
        assert_eq!(cloud_status(error), 412);
    }

    #[tokio::test]
    async fn a_second_push_replaces_the_vault_at_the_version_it_read() {
        let alice = MemberKeypair::generate();
        let bob = MemberKeypair::generate();
        let (base, team) = serve(FakeTeam::with_members(&[
            ("alice", Some(&alice)),
            ("bob", Some(&bob)),
        ]));

        push_for_project(
            &base,
            "alice",
            TEAM,
            PROJECT,
            secrets(&[("A", "1")]),
            &alice,
        )
        .await
        .unwrap();
        let second = push_for_project(&base, "bob", TEAM, PROJECT, secrets(&[("B", "2")]), &bob)
            .await
            .unwrap();
        assert_eq!(second.new_version, 2);
        assert_eq!(team.lock().unwrap().pushes[1]["expected_version"], 1);

        let (pulled, version) = pull_for_project(&base, "alice", TEAM, PROJECT, &alice)
            .await
            .unwrap();
        assert_eq!(plain(&pulled), plain(&secrets(&[("B", "2")])));
        assert_eq!(version, 2);
    }

    #[tokio::test]
    async fn push_of_an_empty_vault_fails_before_any_request() {
        let (listener, base) = unused_local_listener();
        let error = push_for_project(
            &base,
            "alice",
            TEAM,
            PROJECT,
            BTreeMap::new(),
            &MemberKeypair::generate(),
        )
        .await
        .err()
        .unwrap();
        assert!(
            error.to_string().contains("local vault is empty"),
            "{error}"
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn push_by_a_non_member_stops_at_key_registration() {
        // The server refuses the caller's key, so nothing is encrypted for
        // or sent to the team vault.
        let (base, team) = serve(FakeTeam::with_members(&[("bob", None)]));
        let error = push_for_project(
            &base,
            "alice",
            TEAM,
            PROJECT,
            secrets(&[("A", "1")]),
            &MemberKeypair::generate(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(cloud_status(error), 403);
        assert!(team.lock().unwrap().pushes.is_empty());
    }

    #[tokio::test]
    async fn pull_without_a_team_vault_names_the_next_step() {
        let alice = MemberKeypair::generate();
        let (base, _) = serve(FakeTeam::with_members(&[("alice", Some(&alice))]));
        let error = pull_for_project(&base, "alice", TEAM, PROJECT, &alice)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("No team vault for project proj-1 on team team-1"),
            "{error}"
        );
        assert!(error.contains("Push from a member first"), "{error}");
    }

    #[tokio::test]
    async fn pull_refuses_a_truncated_or_tampered_blob() {
        let alice = MemberKeypair::generate();
        let share =
            team_crypto::seal_sym_key(&team_crypto::generate_sym_key(), &alice.public_b64())
                .unwrap();
        let mut shares = serde_json::Map::new();
        shares.insert("alice".to_string(), serde_json::to_value(&share).unwrap());
        let mut fake = FakeTeam::with_members(&[("alice", Some(&alice))]);
        fake.vault = Some(StoredVault {
            blob: B64.encode([7_u8; MIN_FRAMED_LEN - 1]),
            version: 3,
            shares,
        });
        let (base, team) = serve(fake);
        let error = pull_for_project(&base, "alice", TEAM, PROJECT, &alice)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("too short"), "{error}");

        // Long enough, but sealed under a different key: the AEAD refuses it.
        team.lock().unwrap().vault.as_mut().unwrap().blob = B64.encode([7_u8; 64]);
        assert!(pull_for_project(&base, "alice", TEAM, PROJECT, &alice)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn rotation_re_keys_the_same_contents_for_current_members_only() {
        let alice = MemberKeypair::generate();
        let bob = MemberKeypair::generate();
        let carol = MemberKeypair::generate();
        let (base, team) = serve(FakeTeam::with_members(&[
            ("alice", Some(&alice)),
            ("bob", Some(&bob)),
            ("carol", Some(&carol)),
        ]));
        let pairs = [("API_KEY", "value-one"), ("DB_URL", "value-two")];
        push_for_project(&base, "alice", TEAM, PROJECT, secrets(&pairs), &alice)
            .await
            .unwrap();
        let (v1_blob, carol_v1_share) = {
            let mut team = team.lock().unwrap();
            let vault = team.vault.as_ref().unwrap();
            let carol_share: KeyShare =
                serde_json::from_value(vault.shares["carol"].clone()).unwrap();
            let blob = vault.blob.clone();
            // Carol leaves the team; dave joins without a key yet.
            team.members.retain(|(id, _)| id != "carol");
            team.members.push(("dave".to_string(), None));
            (blob, carol_share)
        };

        let outcome = rotate_vault(&base, "bob", TEAM, PROJECT, &bob)
            .await
            .unwrap();
        assert_eq!(outcome.new_version, 2);
        assert_eq!((outcome.recipients, outcome.skipped), (2, 1));
        assert_eq!(outcome.secret_count, 2);
        let v2_blob = team.lock().unwrap().vault.as_ref().unwrap().blob.clone();
        assert_ne!(v2_blob, v1_blob, "rotation must re-encrypt");
        assert_eq!(team.lock().unwrap().pushes[1]["expected_version"], 1);

        let want = plain(&secrets(&pairs));
        for (who, kp) in [("alice", &alice), ("bob", &bob)] {
            let (pulled, version) = pull_for_project(&base, who, TEAM, PROJECT, kp)
                .await
                .unwrap();
            assert_eq!(plain(&pulled), want, "{who}");
            assert_eq!(version, 2);
        }

        // Carol gets no new share, and the key she still holds from v1
        // does not open the rotated blob.
        let error = pull_for_project(&base, "carol", TEAM, PROJECT, &carol)
            .await
            .err()
            .unwrap();
        assert_eq!(cloud_status(error), 412);
        let old_key = team_crypto::open_sym_key(&carol_v1_share, &carol).unwrap();
        let framed = B64.decode(v2_blob).unwrap();
        assert!(crate::blob_format::open_team_blob(&framed, &old_key).is_err());
    }

    #[tokio::test]
    async fn rotation_refuses_to_overwrite_a_push_that_landed_after_its_pull() {
        let alice = MemberKeypair::generate();
        let (base, team) = serve(FakeTeam::with_members(&[("alice", Some(&alice))]));
        push_for_project(
            &base,
            "alice",
            TEAM,
            PROJECT,
            secrets(&[("A", "1")]),
            &alice,
        )
        .await
        .unwrap();
        let before = team.lock().unwrap().vault.as_ref().unwrap().blob.clone();
        team.lock().unwrap().bump_after_next_pull = true;

        let error = rotate_vault(&base, "alice", TEAM, PROJECT, &alice)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                error,
                PhantomError::VersionConflict {
                    local: 1,
                    remote: 2
                }
            ),
            "{error}"
        );
        let team = team.lock().unwrap();
        assert_eq!(team.pushes[1]["expected_version"], 1, "the version it read");
        assert_eq!(
            team.vault.as_ref().unwrap().blob,
            before,
            "nothing replaced"
        );
    }

    #[tokio::test]
    async fn rotation_without_a_readable_vault_changes_nothing() {
        let alice = MemberKeypair::generate();
        let (base, team) = serve(FakeTeam::with_members(&[("alice", Some(&alice))]));
        assert!(rotate_vault(&base, "alice", TEAM, PROJECT, &alice)
            .await
            .is_err());
        assert!(team.lock().unwrap().pushes.is_empty());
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
