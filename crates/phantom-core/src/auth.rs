use crate::error::{PhantomError, Result};
use serde::{Deserialize, Serialize};

const KEYCHAIN_SERVICE: &str = "phantom-cloud";
const TOKEN_KEY: &str = "access_token";
const CLOUD_VAULT_KEY_PREFIX: &str = "phantom-cloud:vault_key";
const TEAM_PUBKEY: &str = "phantom-cloud:team_pubkey";
const TEAM_SECKEY: &str = "phantom-cloud:team_seckey";

fn os_keychain_entry(service: &str, account: &str) -> keyring_core::Result<keyring_core::Entry> {
    #[cfg(target_os = "linux")]
    {
        use keyring_core::api::CredentialStoreApi;
        // The vault crate also compiles Secret Service support for an explicit,
        // per-project migration. Ambient cloud credentials must stay on
        // keyutils until that migration runs, so they are pinned to that store.
        linux_keyutils_keyring_store::Store::new()?.build(service, account, None)
    }
    #[cfg(target_os = "macos")]
    {
        use keyring_core::api::CredentialStoreApi;
        crate::noninteractive::require()
            .map_err(|e| keyring_core::Error::NoStorageAccess(Box::new(e)))?;
        apple_native_keyring_store::keychain::Store::new()?.build(service, account, None)
    }
    #[cfg(target_os = "windows")]
    {
        use keyring_core::api::CredentialStoreApi;
        windows_native_keyring_store::Store::new()?.build(service, account, None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        // No platform store crate is linked here; `Entry::new` reports
        // `NoDefaultStore` at runtime, as keyring 3 did on these targets.
        keyring_core::Entry::new(service, account)
    }
}

#[derive(Debug, Deserialize)]
pub struct DeviceFlowResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub interval: u64,
    pub expires_in: u64,
}

#[derive(Debug, Deserialize)]
pub struct PollResponse {
    pub status: String,
    pub access_token: Option<String>,
    pub user: Option<UserInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub email: Option<String>,
    pub github_login: String,
    pub plan: String,
    pub vaults_count: Option<u64>,
}

/// Shown when the device-flow or identity request never reaches Phantom Cloud.
/// Names the network as the likely fault and the command that retries the login.
const CLOUD_UNREACHABLE: &str =
    "could not reach Phantom Cloud; check your network connection, then run `phantom login` again";

/// Initiate the device auth flow. Returns a code the user must enter in the browser.
pub async fn initiate_device_flow(api_base: &str) -> Result<DeviceFlowResponse> {
    let client = crate::cloud_http::client()?;
    let resp = client
        .post(format!("{api_base}/auth/device/initiate"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .map_err(|_| PhantomError::AuthError(CLOUD_UNREACHABLE.to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        return Err(crate::cloud_http::response_error(
            status,
            "Device authorization initiation",
            "Phantom Cloud rejected the request",
        ));
    }

    let status = resp.status().as_u16();
    let bytes =
        crate::cloud_http::read_bounded_response(resp, "Device authorization initiation").await?;
    crate::cloud_http::parse_json(&bytes, status, "Device authorization initiation")
}

/// Poll for device approval. Returns the access token once approved.
pub async fn poll_for_token(api_base: &str, device_code: &str) -> Result<PollResponse> {
    let client = crate::cloud_http::client()?;
    let resp = client
        .post(format!("{api_base}/auth/device/poll"))
        .json(&serde_json::json!({ "device_code": device_code }))
        .send()
        .await
        .map_err(|_| PhantomError::AuthError("Device authorization poll failed".to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        return Err(crate::cloud_http::response_error(
            status,
            "Device authorization poll",
            "Phantom Cloud rejected the request",
        ));
    }

    let status = resp.status().as_u16();
    let bytes = crate::cloud_http::read_bounded_response(resp, "Device authorization poll").await?;
    crate::cloud_http::parse_json(&bytes, status, "Device authorization poll")
}

/// Get current user info from the API.
pub async fn get_user_info(api_base: &str, token: &str) -> Result<UserInfo> {
    let client = crate::cloud_http::client()?;
    let resp = client
        .get(format!("{api_base}/me"))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| PhantomError::AuthError(CLOUD_UNREACHABLE.to_string()))?;

    if resp.status().as_u16() == 401 {
        return Err(PhantomError::AuthRequired);
    }

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        return Err(crate::cloud_http::response_error(
            status,
            "Phantom Cloud account lookup",
            "Phantom Cloud rejected the request",
        ));
    }

    let status = resp.status().as_u16();
    let bytes =
        crate::cloud_http::read_bounded_response(resp, "Phantom Cloud account lookup").await?;
    crate::cloud_http::parse_json(&bytes, status, "Phantom Cloud account lookup")
}

/// An OS keychain refusal on a Phantom Cloud credential (sign-in token, cloud
/// vault key, team keypair). These are not network failures, so they are not
/// `AuthError`, whose next step is "check your network": the fix is to unlock
/// the keychain from an interactive terminal.
fn keychain_error(context: &str, error: impl std::fmt::Display) -> PhantomError {
    PhantomError::VaultError(format!(
        "{context}: {error}. Unlock the OS keychain and retry from a terminal (a background agent cannot answer a keychain prompt)"
    ))
}

/// Store the access token in the OS keychain.
pub fn store_token(token: &str) -> Result<()> {
    let entry = os_keychain_entry(KEYCHAIN_SERVICE, TOKEN_KEY)
        .map_err(|e| keychain_error("Could not open the OS keychain to save your sign-in", e))?;
    entry
        .set_password(token)
        .map_err(|e| keychain_error("Could not save your sign-in to the OS keychain", e))?;
    Ok(())
}

/// Load the access token from the OS keychain.
pub fn load_token() -> Option<String> {
    let entry = os_keychain_entry(KEYCHAIN_SERVICE, TOKEN_KEY).ok()?;
    entry.get_password().ok()
}

/// Require an access token, returning AuthRequired error if not found.
pub fn require_token() -> Result<String> {
    load_token().ok_or(PhantomError::AuthRequired)
}

/// Clear the access token from the OS keychain.
pub fn clear_token() -> Result<()> {
    if let Ok(entry) = os_keychain_entry(KEYCHAIN_SERVICE, TOKEN_KEY) {
        let _ = entry.delete_credential();
    }
    Ok(())
}

/// Get or create a cloud vault encryption passphrase.
/// Stored in OS keychain — never transmitted to the server.
///
/// A new passphrase is generated only when the keychain reports that no entry
/// exists. Any other read failure (a locked or unreachable keychain, an access
/// denial, an undecodable value) is returned as an error: generating here
/// would overwrite the stored key and leave every vault already pushed under
/// it undecryptable.
pub fn get_or_create_cloud_passphrase() -> Result<String> {
    let entry = os_keychain_entry(KEYCHAIN_SERVICE, CLOUD_VAULT_KEY_PREFIX)
        .map_err(|e| keychain_error("Could not open the cloud vault key in the OS keychain", e))?;
    get_or_create_cloud_passphrase_in(&entry)
}

fn get_or_create_cloud_passphrase_in(entry: &keyring_core::Entry) -> Result<String> {
    match entry.get_password() {
        Ok(passphrase) => return Ok(passphrase),
        Err(keyring_core::Error::NoEntry) => {}
        Err(e) => {
            return Err(keychain_error(
                "Could not read the cloud vault key from the OS keychain; no new key was \
                 created, because replacing it would make vaults already pushed with it \
                 undecryptable",
                e,
            ))
        }
    }

    // Generate new passphrase
    let passphrase = crate::digest::random_hex::<32>();

    entry.set_password(&passphrase).map_err(|e| {
        keychain_error(
            "Could not save the new cloud vault key to the OS keychain",
            e,
        )
    })?;

    Ok(passphrase)
}

/// Load the user's long-lived team-vault X25519 keypair, generating
/// and persisting one in the OS keychain on first call. The private key
/// never leaves the keychain.
///
/// A keypair is generated only when the keychain reports that an entry does
/// not exist. Any other read failure is returned as an error: generating here
/// would overwrite the private key that existing team vault key shares are
/// encrypted to.
pub fn get_or_create_team_keypair() -> Result<crate::team_crypto::MemberKeypair> {
    let pub_entry = os_keychain_entry(KEYCHAIN_SERVICE, TEAM_PUBKEY)
        .map_err(|e| keychain_error("Could not open the team public key in the OS keychain", e))?;
    let sec_entry = os_keychain_entry(KEYCHAIN_SERVICE, TEAM_SECKEY)
        .map_err(|e| keychain_error("Could not open the team private key in the OS keychain", e))?;
    get_or_create_team_keypair_in(&pub_entry, &sec_entry)
}

fn get_or_create_team_keypair_in(
    pub_entry: &keyring_core::Entry,
    sec_entry: &keyring_core::Entry,
) -> Result<crate::team_crypto::MemberKeypair> {
    let unreadable = |what: &str, e: keyring_core::Error| {
        keychain_error(
            &format!(
                "Could not read the team {what} from the OS keychain; no new keypair was \
                 created, because replacing it would make team vault keys already shared \
                 with you unrecoverable"
            ),
            e,
        )
    };
    let public = match pub_entry.get_password() {
        Ok(value) => Some(value),
        Err(keyring_core::Error::NoEntry) => None,
        Err(e) => return Err(unreadable("public key", e)),
    };
    let private = match sec_entry.get_password() {
        Ok(value) => Some(value),
        Err(keyring_core::Error::NoEntry) => None,
        Err(e) => return Err(unreadable("private key", e)),
    };
    if let (Some(pub_b64), Some(sec_b64)) = (public, private) {
        return crate::team_crypto::MemberKeypair::from_base64(&pub_b64, &sec_b64);
    }

    // First use — generate and persist.
    //
    // Write the private key FIRST. If we crash between the two writes,
    // the keychain ends up with a private key but no public key — the
    // next load() call sees the public-key entry missing, falls into this
    // generate-and-persist branch, and overwrites the orphan privkey
    // with a fresh pair. Doing it the other way round (pub first) leaves
    // the keychain with a public key whose private key never existed,
    // and any vault key shares already encrypted to that pubkey become
    // permanently unrecoverable on this machine.
    let kp = crate::team_crypto::MemberKeypair::generate();
    sec_entry.set_password(&kp.secret_b64()).map_err(|e| {
        keychain_error(
            "Could not save the new team private key to the OS keychain",
            e,
        )
    })?;
    pub_entry.set_password(&kp.public_b64()).map_err(|e| {
        keychain_error(
            "Could not save the new team public key to the OS keychain",
            e,
        )
    })?;
    Ok(kp)
}

/// Return the only origin allowed to receive Phantom Cloud credentials.
///
/// This must not be runtime-configurable. Environment variables are inside an
/// agent's authority in common coding workflows; accepting an alternate host
/// here would let prompt-injected code redirect a keychain bearer or encrypted
/// team-vault payload away from Phantom Cloud. Network-level integration tests
/// should exercise the lower-level request helpers with an explicit URL and a
/// test-only bearer instead of changing this production credential boundary.
pub fn api_base_url() -> Result<String> {
    api_base_url_given(std::env::var_os("PHANTOM_API_URL").is_some())
}

fn api_base_url_given(override_set: bool) -> Result<String> {
    const DEFAULT: &str = "https://phm.dev/api/v1";
    if override_set {
        // `Other`, not `AuthError`: that variant's next step is "check your
        // network", and the fix here is to unset the variable.
        return Err(PhantomError::Other(
            "PHANTOM_API_URL overrides are disabled because Phantom Cloud credentials may only be sent to https://phm.dev. Unset it (`unset PHANTOM_API_URL`, or `Remove-Item Env:PHANTOM_API_URL` in PowerShell) and rerun the command"
                .to_string(),
        ));
    }
    Ok(DEFAULT.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyring_core::api::CredentialStoreApi;

    #[test]
    fn uses_the_canonical_phantom_cloud_origin() {
        assert_eq!(api_base_url().unwrap(), "https://phm.dev/api/v1");
    }

    #[tokio::test]
    async fn unreachable_cloud_error_says_what_failed_and_what_to_do() {
        // Bind then drop a loopback listener so the port is closed for the call.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let api_base = format!("http://127.0.0.1:{port}/api/v1");
        let error = initiate_device_flow(&api_base).await.unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("could not reach Phantom Cloud"),
            "{message}"
        );
        assert!(
            message.contains("check your network connection"),
            "{message}"
        );
        assert!(message.contains("`phantom login` again"), "{message}");
    }

    use crate::cloud_http::test_http::serve_once;

    const ECHOED: &str = "server-echoed-secret-value";

    #[tokio::test]
    async fn device_flow_initiation_returns_the_code_the_user_must_enter() {
        let (base, request) = serve_once(
            "200 OK",
            r#"{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"https://phm.dev/device","interval":5,"expires_in":600}"#,
        );
        let flow = initiate_device_flow(&base).await.unwrap();
        assert_eq!(flow.user_code, "ABCD-1234");
        assert_eq!(flow.verification_uri, "https://phm.dev/device");
        assert_eq!((flow.interval, flow.expires_in), (5, 600));
        let request = request.join().unwrap();
        assert!(
            request.starts_with("POST /auth/device/initiate "),
            "{request}"
        );
    }

    #[tokio::test]
    async fn device_flow_rejections_report_the_status_and_never_echo_the_body() {
        let (base, _) = serve_once("503 Service Unavailable", ECHOED);
        let message = initiate_device_flow(&base).await.unwrap_err().to_string();
        assert!(message.contains("HTTP 503"), "{message}");
        assert!(
            message.contains("Device authorization initiation"),
            "{message}"
        );
        assert!(!message.contains(ECHOED), "{message}");

        let (base, _) = serve_once("200 OK", ECHOED);
        let message = initiate_device_flow(&base).await.unwrap_err().to_string();
        assert!(message.contains("invalid JSON"), "{message}");
        assert!(!message.contains(ECHOED), "{message}");
    }

    #[tokio::test]
    async fn polling_sends_the_device_code_and_reads_the_approved_token_and_user() {
        let (base, request) = serve_once(
            "200 OK",
            r#"{"status":"approved","access_token":"tok","user":{"email":null,"github_login":"octo","plan":"free","vaults_count":2}}"#,
        );
        let poll = poll_for_token(&base, "dc-123").await.unwrap();
        assert_eq!(poll.status, "approved");
        assert_eq!(poll.access_token.as_deref(), Some("tok"));
        let user = poll.user.unwrap();
        assert_eq!(
            (user.github_login.as_str(), user.plan.as_str()),
            ("octo", "free")
        );
        assert_eq!((user.email, user.vaults_count), (None, Some(2)));
        let request = request.join().unwrap();
        assert!(request.starts_with("POST /auth/device/poll "), "{request}");
        assert!(request.contains(r#""device_code":"dc-123""#), "{request}");
    }

    #[tokio::test]
    async fn a_pending_poll_carries_no_token() {
        let (base, _) = serve_once("200 OK", r#"{"status":"pending"}"#);
        let poll = poll_for_token(&base, "dc").await.unwrap();
        assert_eq!(poll.status, "pending");
        assert!(poll.access_token.is_none() && poll.user.is_none());
    }

    #[tokio::test]
    async fn a_rejected_poll_reports_the_status_and_never_echoes_the_body() {
        let (base, _) = serve_once("429 Too Many Requests", ECHOED);
        let message = poll_for_token(&base, "dc").await.unwrap_err().to_string();
        assert!(message.contains("HTTP 429"), "{message}");
        assert!(message.contains("Device authorization poll"), "{message}");
        assert!(!message.contains(ECHOED), "{message}");
    }

    #[tokio::test]
    async fn account_lookup_sends_the_bearer_token_and_parses_the_user() {
        let (base, request) = serve_once(
            "200 OK",
            r#"{"email":"a@example.com","github_login":"octo","plan":"pro","vaults_count":null}"#,
        );
        let user = get_user_info(&base, "the-bearer").await.unwrap();
        assert_eq!(user.github_login, "octo");
        assert_eq!(user.plan, "pro");
        assert_eq!(user.email.as_deref(), Some("a@example.com"));
        let request = request.join().unwrap();
        assert!(request.starts_with("GET /me "), "{request}");
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer the-bearer"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn an_expired_token_asks_the_user_to_log_in_again() {
        let (base, _) = serve_once("401 Unauthorized", ECHOED);
        let error = get_user_info(&base, "stale").await.unwrap_err();
        assert!(matches!(error, PhantomError::AuthRequired), "{error:?}");
        assert!(error.to_string().contains("phantom login"), "{error}");
    }

    #[tokio::test]
    async fn account_lookup_failures_are_cloud_errors_without_the_body() {
        let (base, _) = serve_once("500 Internal Server Error", ECHOED);
        let error = get_user_info(&base, "t").await.unwrap_err();
        assert!(
            matches!(error, PhantomError::CloudError { status: 500, .. }),
            "{error:?}"
        );
        assert!(!error.to_string().contains(ECHOED), "{error}");

        let (base, _) = serve_once("200 OK", r#"{"plan":"pro"}"#);
        let error = get_user_info(&base, "t").await.unwrap_err();
        assert!(error.to_string().contains("invalid JSON"), "{error}");
    }

    fn mock_entry() -> keyring_core::Entry {
        keyring_core::mock::Store::new()
            .unwrap()
            .build("svc", "usr", None)
            .unwrap()
    }

    fn fail_next_read(entry: &keyring_core::Entry) {
        entry
            .as_any()
            .downcast_ref::<keyring_core::mock::Cred>()
            .unwrap()
            .set_error(keyring_core::Error::NoStorageAccess(
                "keychain locked".into(),
            ));
    }

    #[test]
    fn cloud_vault_key_is_created_only_when_absent() {
        let entry = mock_entry();
        let created = get_or_create_cloud_passphrase_in(&entry).unwrap();
        assert_eq!(created.len(), 64);
        let again = get_or_create_cloud_passphrase_in(&entry).unwrap();
        assert!(
            created == again,
            "an existing cloud vault key must be reused"
        );
    }

    #[test]
    fn unreadable_cloud_vault_key_is_an_error_not_a_replacement() {
        let entry = mock_entry();
        let original = get_or_create_cloud_passphrase_in(&entry).unwrap();
        fail_next_read(&entry);
        assert!(
            get_or_create_cloud_passphrase_in(&entry).is_err(),
            "a keychain read failure must not be treated as a missing key"
        );
        let after = entry.get_password().unwrap();
        assert!(original == after, "the stored cloud vault key was replaced");
    }

    #[test]
    fn an_api_url_override_says_to_unset_it_not_to_check_the_network() {
        let error = api_base_url_given(true).unwrap_err();
        let message = error.to_string();
        assert!(matches!(error, PhantomError::Other(_)), "{error:?}");
        // docs/troubleshooting.md quotes this phrase as a heading.
        assert!(
            message.contains("PHANTOM_API_URL overrides are disabled"),
            "{message}"
        );
        assert!(message.contains("`unset PHANTOM_API_URL`"), "{message}");
        assert!(!message.contains("network"), "{message}");
    }

    #[test]
    fn a_locked_keychain_says_unlock_it_not_check_the_network() {
        let entry = mock_entry();
        get_or_create_cloud_passphrase_in(&entry).unwrap();
        fail_next_read(&entry);
        let cloud = get_or_create_cloud_passphrase_in(&entry).unwrap_err();

        let (pub_entry, sec_entry) = (mock_entry(), mock_entry());
        get_or_create_team_keypair_in(&pub_entry, &sec_entry).unwrap();
        fail_next_read(&sec_entry);
        // `MemberKeypair` is not `Debug` (it holds a private key), so no unwrap_err.
        let Err(team) = get_or_create_team_keypair_in(&pub_entry, &sec_entry) else {
            panic!("a locked keychain must not yield a keypair");
        };

        for (error, what) in [(cloud, "cloud vault key"), (team, "team private key")] {
            let message = error.to_string();
            assert!(matches!(error, PhantomError::VaultError(_)), "{error:?}");
            assert!(message.contains(what), "{message}");
            assert!(message.contains("keychain locked"), "{message}");
            assert!(message.contains("Unlock the OS keychain"), "{message}");
            assert!(!message.contains("network"), "{message}");
        }
    }

    #[test]
    fn team_keypair_is_created_only_when_absent() {
        let (pub_entry, sec_entry) = (mock_entry(), mock_entry());
        let created = get_or_create_team_keypair_in(&pub_entry, &sec_entry).unwrap();
        let again = get_or_create_team_keypair_in(&pub_entry, &sec_entry).unwrap();
        assert!(created.public_b64() == again.public_b64());
    }

    #[test]
    fn unreadable_team_keypair_is_an_error_not_a_replacement() {
        for fail_private in [false, true] {
            let (pub_entry, sec_entry) = (mock_entry(), mock_entry());
            get_or_create_team_keypair_in(&pub_entry, &sec_entry).unwrap();
            let original = sec_entry.get_password().unwrap();
            fail_next_read(if fail_private { &sec_entry } else { &pub_entry });
            assert!(
                get_or_create_team_keypair_in(&pub_entry, &sec_entry).is_err(),
                "a keychain read failure must not be treated as a missing keypair"
            );
            let after = sec_entry.get_password().unwrap();
            assert!(
                original == after,
                "the stored team private key was replaced"
            );
        }
    }
}
