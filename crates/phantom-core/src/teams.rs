use crate::error::{PhantomError, Result};
use crate::team_crypto::KeyShare;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Deserialize)]
pub struct Team {
    pub id: String,
    pub name: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct TeamMember {
    pub github_login: String,
    pub email: Option<String>,
    pub role: String,
}

#[derive(Debug, Deserialize)]
struct TeamsResp {
    teams: Vec<Team>,
}

#[derive(Debug, Deserialize)]
struct TeamResp {
    team: Team,
}

#[derive(Debug, Deserialize)]
struct TeamMembersResp {
    members: Vec<TeamMember>,
}

fn validate_api_id(label: &str, value: &str) -> Result<()> {
    if !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Ok(())
    } else {
        Err(PhantomError::CloudError {
            status: 0,
            message: format!("Invalid {label} for Phantom Cloud request"),
        })
    }
}

async fn parse_success<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    status: u16,
    operation: &str,
) -> Result<T> {
    let bytes = crate::cloud_http::read_bounded_response(response, operation).await?;
    crate::cloud_http::parse_json(&bytes, status, operation)
}

fn rejected(status: u16, operation: &str) -> PhantomError {
    crate::cloud_http::response_error(status, operation, "Phantom Cloud rejected the request")
}

/// List all teams the authenticated user belongs to.
pub async fn list_teams(api_base: &str, token: &str) -> Result<Vec<Team>> {
    let client = crate::cloud_http::client()?;
    let resp =
        crate::cloud_http::send(client.get(format!("{api_base}/teams")).bearer_auth(token)).await?;

    let status = resp.status().as_u16();

    match status {
        200 => parse_success::<TeamsResp>(resp, status, "Team list")
            .await
            .map(|response| response.teams),
        401 => Err(PhantomError::AuthRequired),
        _ => Err(rejected(status, "Team list")),
    }
}

/// Create a new team. Requires a Pro plan.
pub async fn create_team(api_base: &str, token: &str, name: &str) -> Result<Team> {
    let client = crate::cloud_http::client()?;
    let resp = crate::cloud_http::send(
        client
            .post(format!("{api_base}/teams"))
            .bearer_auth(token)
            .json(&serde_json::json!({ "name": name })),
    )
    .await?;

    let status = resp.status().as_u16();

    match status {
        200 | 201 => parse_success::<TeamResp>(resp, status, "Team creation")
            .await
            .map(|response| response.team),
        401 => Err(PhantomError::AuthRequired),
        402 => Err(PhantomError::PlanRequired),
        _ => Err(rejected(status, "Team creation")),
    }
}

/// List members of a team.
pub async fn list_members(api_base: &str, token: &str, team_id: &str) -> Result<Vec<TeamMember>> {
    validate_api_id("team ID", team_id)?;
    let client = crate::cloud_http::client()?;
    let resp = crate::cloud_http::send(
        client
            .get(format!("{api_base}/teams/{team_id}/members"))
            .bearer_auth(token),
    )
    .await?;

    let status = resp.status().as_u16();

    match status {
        200 => parse_success::<TeamMembersResp>(resp, status, "Team member list")
            .await
            .map(|response| response.members),
        401 => Err(PhantomError::AuthRequired),
        _ => Err(rejected(status, "Team member list")),
    }
}

/// Invite a member to a team by GitHub login. Requires owner or admin role.
pub async fn invite_member(
    api_base: &str,
    token: &str,
    team_id: &str,
    github_login: &str,
    role: &str,
) -> Result<()> {
    validate_api_id("team ID", team_id)?;
    let client = crate::cloud_http::client()?;
    let resp = crate::cloud_http::send(
        client
            .post(format!("{api_base}/teams/{team_id}/members"))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "github_login": github_login,
                "role": role,
            })),
    )
    .await?;

    let status = resp.status().as_u16();

    match status {
        200 | 201 => Ok(()),
        401 => Err(PhantomError::AuthRequired),
        402 => Err(PhantomError::PlanRequired),
        _ => Err(rejected(status, "Team member invitation")),
    }
}

// ── Team-vault sharing ──────────────────────────────────────────────────

/// One member's record as needed for team-vault push: the user_id and
/// (if registered) their public key. Members without a public key are
/// returned with `public_key: None` and silently excluded from shares.
#[derive(Debug, Deserialize)]
pub struct TeamMemberKey {
    pub user_id: String,
    pub public_key: Option<String>,
}

/// Server response wrapper for GET /teams/:id/key.
#[derive(Debug, Deserialize)]
struct TeamMemberKeysResp {
    members: Vec<TeamMemberKey>,
}

/// List the team's member user_ids + public keys. Used by `team vault
/// push` to know who to encrypt the symmetric key to.
pub async fn list_team_member_keys(
    api_base: &str,
    token: &str,
    team_id: &str,
) -> Result<Vec<TeamMemberKey>> {
    validate_api_id("team ID", team_id)?;
    let client = crate::cloud_http::client()?;
    let resp = crate::cloud_http::send(
        client
            .get(format!("{api_base}/teams/{team_id}/key"))
            .bearer_auth(token),
    )
    .await?;
    let status = resp.status().as_u16();
    match status {
        200 => parse_success::<TeamMemberKeysResp>(resp, status, "Team public-key list")
            .await
            .map(|response| response.members),
        401 => Err(PhantomError::AuthRequired),
        _ => Err(rejected(status, "Team public-key list")),
    }
}

/// Register or update the caller's team-vault public key on this team.
pub async fn register_team_key(
    api_base: &str,
    token: &str,
    team_id: &str,
    public_key_b64: &str,
) -> Result<()> {
    validate_api_id("team ID", team_id)?;
    let client = crate::cloud_http::client()?;
    let resp = crate::cloud_http::send(
        client
            .post(format!("{api_base}/teams/{team_id}/key"))
            .bearer_auth(token)
            .json(&serde_json::json!({ "public_key": public_key_b64 })),
    )
    .await?;
    let status = resp.status().as_u16();
    match status {
        200 => Ok(()),
        401 => Err(PhantomError::AuthRequired),
        _ => Err(rejected(status, "Team public-key registration")),
    }
}

/// Server response for a team-vault pull.
#[derive(Debug, Deserialize)]
pub struct PulledTeamVault {
    pub encrypted_blob: String,
    pub version: u64,
    pub my_share: KeyShare,
}

/// Pull a team vault. Server returns the encrypted blob, current
/// version, and the caller's key share. Returns `Ok(None)` if the
/// vault doesn't exist yet.
pub async fn pull_team_vault(
    api_base: &str,
    token: &str,
    team_id: &str,
    project_id: &str,
) -> Result<Option<PulledTeamVault>> {
    validate_api_id("team ID", team_id)?;
    validate_api_id("project ID", project_id)?;
    let client = crate::cloud_http::client()?;
    let resp = crate::cloud_http::send(
        client
            .get(format!("{api_base}/teams/{team_id}/vaults/{project_id}"))
            .bearer_auth(token),
    )
    .await?;
    let status = resp.status().as_u16();
    match status {
        200 => {
            let v = parse_success::<PulledTeamVault>(resp, status, "Team vault pull").await?;
            Ok(Some(v))
        }
        404 => Ok(None),
        401 => Err(PhantomError::AuthRequired),
        _ => Err(rejected(status, "Team vault pull")),
    }
}

#[derive(Debug, Serialize)]
struct PushTeamVaultBody<'a> {
    encrypted_blob: &'a str,
    expected_version: u64,
    key_shares: HashMap<String, KeyShare>,
}

/// Push a team vault. `key_shares` must cover every team member with a
/// registered public_key — the server returns 400 with a missing/extra
/// list if not. Returns the new version on success.
///
/// `expected_version: None` means "no team vault yet" and is sent as `0`,
/// the server's create-only version; the server refuses a `null` version.
pub async fn push_team_vault(
    api_base: &str,
    token: &str,
    team_id: &str,
    project_id: &str,
    encrypted_blob: &str,
    expected_version: Option<u64>,
    key_shares: HashMap<String, KeyShare>,
) -> Result<u64> {
    validate_api_id("team ID", team_id)?;
    validate_api_id("project ID", project_id)?;
    let client = crate::cloud_http::client()?;
    let body = PushTeamVaultBody {
        encrypted_blob,
        expected_version: expected_version.unwrap_or(0),
        key_shares,
    };
    let resp = crate::cloud_http::send(
        client
            .post(format!("{api_base}/teams/{team_id}/vaults/{project_id}"))
            .bearer_auth(token)
            .json(&body),
    )
    .await?;
    let status = resp.status().as_u16();
    match status {
        200 => {
            #[derive(Deserialize)]
            struct PushResp {
                version: u64,
            }
            parse_success::<PushResp>(resp, status, "Team vault push")
                .await
                .map(|response| response.version)
        }
        401 => Err(PhantomError::AuthRequired),
        402 => Err(PhantomError::PlanRequired),
        409 => {
            #[derive(Deserialize)]
            struct ConflictResp {
                server_version: u64,
            }
            let conflict =
                parse_success::<ConflictResp>(resp, status, "Team vault push conflict").await?;
            Err(PhantomError::VersionConflict {
                local: expected_version.unwrap_or(0),
                remote: conflict.server_version,
            })
        }
        _ => Err(rejected(status, "Team vault push")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_http::test_http::{serve_once, unused_local_listener};

    const ECHO: &str = "provider-echoed-secret-value";

    fn share() -> KeyShare {
        serde_json::from_value(serde_json::json!({
            "ephemeral_pk": "ZXBo",
            "nonce": "bm9uY2U=",
            "ciphertext": "Y3Q="
        }))
        .unwrap()
    }

    fn cloud_status(error: PhantomError) -> (u16, String) {
        match error {
            PhantomError::CloudError { status, message } => (status, message),
            other => panic!("expected CloudError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn list_teams_sends_the_bearer_and_returns_every_team() {
        let (base, request) = serve_once(
            "200 OK",
            r#"{"teams":[{"id":"team_1","name":"Core","role":"owner"},{"id":"team_2","name":"Ops","role":"member"}]}"#,
        );
        let teams = list_teams(&base, "test-bearer").await.unwrap();
        let summary: Vec<_> = teams
            .iter()
            .map(|t| (t.id.as_str(), t.name.as_str(), t.role.as_str()))
            .collect();
        assert_eq!(
            summary,
            [("team_1", "Core", "owner"), ("team_2", "Ops", "member")]
        );
        let request = request.join().unwrap();
        assert!(request.starts_with("GET /teams "), "{request}");
        assert!(request
            .to_ascii_lowercase()
            .contains("authorization: bearer test-bearer"));
    }

    #[tokio::test]
    async fn create_team_accepts_201_and_maps_plan_and_auth_statuses() {
        let (base, request) = serve_once(
            "201 Created",
            r#"{"team":{"id":"team_9","name":"Platform","role":"owner"}}"#,
        );
        let team = create_team(&base, "t", "Platform").await.unwrap();
        assert_eq!((team.id.as_str(), team.role.as_str()), ("team_9", "owner"));
        let request = request.join().unwrap();
        assert!(request.starts_with("POST /teams "), "{request}");
        assert!(request.ends_with(r#"{"name":"Platform"}"#), "{request}");

        let (base, _) = serve_once("402 Payment Required", "{}");
        assert!(matches!(
            create_team(&base, "t", "x").await.unwrap_err(),
            PhantomError::PlanRequired
        ));
        let (base, _) = serve_once("401 Unauthorized", "{}");
        assert!(matches!(
            create_team(&base, "t", "x").await.unwrap_err(),
            PhantomError::AuthRequired
        ));
    }

    #[tokio::test]
    async fn list_members_returns_logins_and_optional_emails() {
        let (base, request) = serve_once(
            "200 OK",
            r#"{"members":[{"github_login":"octo","email":null,"role":"admin"}]}"#,
        );
        let members = list_members(&base, "t", "team_1").await.unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].github_login, "octo");
        assert_eq!(members[0].email, None);
        assert_eq!(members[0].role, "admin");
        assert!(request
            .join()
            .unwrap()
            .starts_with("GET /teams/team_1/members "));
    }

    #[tokio::test]
    async fn invite_succeeds_on_201_without_a_body_and_sends_login_and_role() {
        let (base, request) = serve_once("201 Created", "");
        invite_member(&base, "t", "team_1", "octo", "member")
            .await
            .unwrap();
        let request = request.join().unwrap();
        assert!(request.starts_with("POST /teams/team_1/members "));
        assert!(request.contains(r#""github_login":"octo""#), "{request}");
        assert!(request.contains(r#""role":"member""#), "{request}");

        let (base, _) = serve_once("402 Payment Required", "{}");
        assert!(matches!(
            invite_member(&base, "t", "team_1", "octo", "member")
                .await
                .unwrap_err(),
            PhantomError::PlanRequired
        ));
    }

    #[tokio::test]
    async fn member_keys_keep_members_without_a_registered_key() {
        let (base, _) = serve_once(
            "200 OK",
            r#"{"members":[{"user_id":"u1","public_key":"cGs="},{"user_id":"u2","public_key":null}]}"#,
        );
        let keys = list_team_member_keys(&base, "t", "team_1").await.unwrap();
        let keys: Vec<_> = keys
            .iter()
            .map(|k| (k.user_id.as_str(), k.public_key.as_deref()))
            .collect();
        assert_eq!(keys, [("u1", Some("cGs=")), ("u2", None)]);
    }

    #[tokio::test]
    async fn register_key_posts_the_public_key_only() {
        let (base, request) = serve_once("200 OK", r#"{"ok":true}"#);
        register_team_key(&base, "t", "team_1", "cGs=")
            .await
            .unwrap();
        let request = request.join().unwrap();
        assert!(request.starts_with("POST /teams/team_1/key "));
        assert!(request.ends_with(r#"{"public_key":"cGs="}"#), "{request}");
    }

    #[tokio::test]
    async fn pull_returns_the_callers_share_and_404_means_no_vault_yet() {
        let (base, request) = serve_once(
            "200 OK",
            r#"{"encrypted_blob":"YmxvYg==","version":4,"my_share":{"ephemeral_pk":"ZXBo","nonce":"bm9uY2U=","ciphertext":"Y3Q="}}"#,
        );
        let pulled = pull_team_vault(&base, "t", "team_1", "proj_1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (pulled.encrypted_blob.as_str(), pulled.version),
            ("YmxvYg==", 4)
        );
        assert_eq!(pulled.my_share.ciphertext, "Y3Q=");
        assert!(request
            .join()
            .unwrap()
            .starts_with("GET /teams/team_1/vaults/proj_1 "));

        let (base, _) = serve_once("404 Not Found", r#"{"error":"vault not found"}"#);
        assert!(pull_team_vault(&base, "t", "team_1", "proj_1")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn push_returns_the_new_version_and_sends_shares_by_member() {
        let (base, request) = serve_once("200 OK", r#"{"version":5,"members_covered":1}"#);
        let shares = HashMap::from([("u1".to_string(), share())]);
        let version = push_team_vault(&base, "t", "team_1", "proj_1", "YmxvYg==", Some(4), shares)
            .await
            .unwrap();
        assert_eq!(version, 5);
        let request = request.join().unwrap();
        assert!(request.starts_with("POST /teams/team_1/vaults/proj_1 "));
        let body: serde_json::Value =
            serde_json::from_str(&request[request.find("\r\n\r\n").unwrap() + 4..]).unwrap();
        assert_eq!(body["expected_version"], 4);
        assert_eq!(body["encrypted_blob"], "YmxvYg==");
        assert_eq!(body["key_shares"]["u1"]["ciphertext"], "Y3Q=");
    }

    /// The server requires a non-negative integer `expected_version` and
    /// answers `null` with 400. With no known version the client must send
    /// the create-only version `0`.
    #[tokio::test]
    async fn push_without_a_known_version_sends_zero_not_null() {
        let (base, request) = serve_once("200 OK", r#"{"version":1}"#);
        push_team_vault(
            &base,
            "t",
            "team_1",
            "proj_1",
            "YmxvYg==",
            None,
            HashMap::new(),
        )
        .await
        .unwrap();
        let request = request.join().unwrap();
        let body: serde_json::Value =
            serde_json::from_str(&request[request.find("\r\n\r\n").unwrap() + 4..]).unwrap();
        assert_eq!(body["expected_version"], 0, "{request}");
    }

    #[tokio::test]
    async fn push_conflict_reports_local_and_server_versions() {
        let (base, _) = serve_once(
            "409 Conflict",
            r#"{"error":"version_conflict","server_version":9}"#,
        );
        match push_team_vault(&base, "t", "team_1", "proj_1", "b", Some(7), HashMap::new())
            .await
            .unwrap_err()
        {
            PhantomError::VersionConflict { local, remote } => assert_eq!((local, remote), (7, 9)),
            other => panic!("expected VersionConflict, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn rejections_and_bad_bodies_keep_the_status_and_never_echo_the_body() {
        let (base, _) = serve_once("500 Internal Server Error", ECHO);
        let (status, message) = cloud_status(list_teams(&base, "t").await.unwrap_err());
        assert_eq!(status, 500);
        assert_eq!(message, "Team list: Phantom Cloud rejected the request");

        let (base, _) = serve_once("412 Precondition Failed", ECHO);
        let (status, message) = cloud_status(
            pull_team_vault(&base, "t", "team_1", "proj_1")
                .await
                .unwrap_err(),
        );
        assert_eq!(status, 412);
        assert!(!message.contains(ECHO), "{message}");

        let (base, _) = serve_once("200 OK", ECHO);
        let (status, message) = cloud_status(list_members(&base, "t", "team_1").await.unwrap_err());
        assert_eq!(status, 200);
        assert_eq!(message, "Team member list: response was invalid JSON");
    }

    /// A redirect must never carry the bearer to another origin: the client
    /// reports the 3xx and the redirect target sees no connection.
    #[tokio::test]
    async fn redirects_are_refused_and_never_followed() {
        let (target, target_base) = unused_local_listener();
        let reply = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {target_base}/teams\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (base, _) = crate::cloud_http::test_http::serve_raw_once(reply.into_bytes());
        let (status, _) = cloud_status(list_teams(&base, "test-bearer").await.unwrap_err());
        assert_eq!(status, 307);
        target.set_nonblocking(true).unwrap();
        assert_eq!(
            target.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    /// Team and project IDs become URL path segments. A value that could
    /// change the route is refused before any connection is opened.
    #[tokio::test]
    async fn cross_route_ids_are_refused_before_any_request() {
        let (listener, base) = unused_local_listener();
        for bad in ["", "../vault", "team/id", "team?id", "team id", "t%2Fx"] {
            assert!(list_members(&base, "t", bad).await.is_err(), "{bad:?}");
            assert!(list_team_member_keys(&base, "t", bad).await.is_err());
            assert!(register_team_key(&base, "t", bad, "pk").await.is_err());
            assert!(invite_member(&base, "t", bad, "octo", "member")
                .await
                .is_err());
            assert!(pull_team_vault(&base, "t", bad, "proj_1").await.is_err());
            assert!(pull_team_vault(&base, "t", "team_1", bad).await.is_err());
            assert!(
                push_team_vault(&base, "t", "team_1", bad, "b", Some(1), HashMap::new())
                    .await
                    .is_err()
            );
        }
        let too_long = "a".repeat(129);
        assert!(list_members(&base, "t", &too_long).await.is_err());
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "a refused ID still reached the network"
        );
    }
}
