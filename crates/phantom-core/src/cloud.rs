use crate::error::{PhantomError, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct PushResponse {
    pub version: u64,
}

#[derive(Debug, Deserialize)]
pub struct PullResponse {
    pub encrypted_blob: String,
    pub version: u64,
}

#[derive(Debug, Deserialize)]
struct VersionConflictResponse {
    server_version: u64,
}

/// Push an encrypted vault blob to the cloud.
pub async fn push(
    api_base: &str,
    token: &str,
    project_id: &str,
    encrypted_blob: &str,
    expected_version: u64,
) -> Result<u64> {
    let client = crate::cloud_http::client()?;
    let resp = client
        .put(format!("{api_base}/vault/push"))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "project_id": project_id,
            "encrypted_blob": encrypted_blob,
            "expected_version": expected_version,
        }))
        .send()
        .await
        .map_err(|_| PhantomError::CloudError {
            status: 0,
            message: "Failed to connect to Phantom Cloud".to_string(),
        })?;

    let status = resp.status().as_u16();

    match status {
        200 | 201 => {
            let bytes = crate::cloud_http::read_bounded_response(resp, "Cloud vault push").await?;
            let push_resp: PushResponse =
                crate::cloud_http::parse_json(&bytes, status, "Cloud vault push")?;
            Ok(push_resp.version)
        }
        402 => Err(PhantomError::PlanRequired),
        409 => {
            let bytes =
                crate::cloud_http::read_bounded_response(resp, "Cloud vault push conflict").await?;
            let conflict: VersionConflictResponse =
                crate::cloud_http::parse_json(&bytes, status, "Cloud vault push conflict")?;
            Err(PhantomError::VersionConflict {
                local: expected_version,
                remote: conflict.server_version,
            })
        }
        401 => Err(PhantomError::AuthRequired),
        _ => Err(crate::cloud_http::response_error(
            status,
            "Cloud vault push",
            "Phantom Cloud rejected the request",
        )),
    }
}

/// Pull an encrypted vault blob from the cloud.
pub async fn pull(api_base: &str, token: &str, project_id: &str) -> Result<Option<PullResponse>> {
    let client = crate::cloud_http::client()?;
    let resp = client
        .get(format!("{api_base}/vault/pull"))
        .bearer_auth(token)
        .query(&[("project_id", project_id)])
        .send()
        .await
        .map_err(|_| PhantomError::CloudError {
            status: 0,
            message: "Failed to connect to Phantom Cloud".to_string(),
        })?;

    let status = resp.status().as_u16();

    match status {
        200 => {
            let bytes = crate::cloud_http::read_bounded_response(resp, "Cloud vault pull").await?;
            let pull_resp: PullResponse =
                crate::cloud_http::parse_json(&bytes, status, "Cloud vault pull")?;
            Ok(Some(pull_resp))
        }
        404 => Ok(None),
        402 => Err(PhantomError::PlanRequired),
        401 => Err(PhantomError::AuthRequired),
        _ => Err(crate::cloud_http::response_error(
            status,
            "Cloud vault pull",
            "Phantom Cloud rejected the request",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Serve exactly one canned HTTP response; returns the base URL and a
    /// handle yielding the raw request the client sent.
    fn serve_once(status_line: &str, body: &str) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let reply = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buf = [0_u8; 4096];
            // Read until headers end and the declared body has arrived.
            loop {
                let n = stream.read(&mut buf).unwrap();
                request.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&request).to_string();
                if let Some(split) = text.find("\r\n\r\n") {
                    let want = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")?
                                .parse::<usize>()
                                .ok()
                        })
                        .unwrap_or(0);
                    if request.len() >= split + 4 + want {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            stream.write_all(reply.as_bytes()).unwrap();
            String::from_utf8_lossy(&request).to_string()
        });
        (base, handle)
    }

    #[tokio::test]
    async fn push_sends_bearer_and_expected_version_and_returns_new_version() {
        let (base, request) = serve_once("201 Created", r#"{"version":8}"#);
        let version = push(&base, "test-bearer", "proj-1", "blob-b64", 7)
            .await
            .unwrap();
        assert_eq!(version, 8);
        let request = request.join().unwrap();
        assert!(request.starts_with("PUT /vault/push "));
        assert!(request
            .to_ascii_lowercase()
            .contains("authorization: bearer test-bearer"));
        assert!(request.contains(r#""expected_version":7"#));
        assert!(request.contains(r#""project_id":"proj-1""#));
    }

    #[tokio::test]
    async fn push_conflict_reports_local_and_remote_versions() {
        let (base, _) = serve_once("409 Conflict", r#"{"server_version":12}"#);
        match push(&base, "t", "p", "b", 7).await.unwrap_err() {
            PhantomError::VersionConflict { local, remote } => {
                assert_eq!((local, remote), (7, 12));
            }
            other => panic!("expected VersionConflict, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn push_maps_auth_and_plan_statuses_to_actionable_errors() {
        let (base, _) = serve_once("401 Unauthorized", "{}");
        assert!(matches!(
            push(&base, "t", "p", "b", 0).await.unwrap_err(),
            PhantomError::AuthRequired
        ));
        let (base, _) = serve_once("402 Payment Required", "{}");
        assert!(matches!(
            push(&base, "t", "p", "b", 0).await.unwrap_err(),
            PhantomError::PlanRequired
        ));
    }

    #[tokio::test]
    async fn server_errors_never_echo_the_response_body() {
        let (base, _) = serve_once("500 Internal Server Error", "provider-echoed-secret-value");
        let message = push(&base, "t", "p", "b", 0).await.unwrap_err().to_string();
        assert!(
            !message.contains("provider-echoed-secret-value"),
            "{message}"
        );
        let (base, _) = serve_once("503 Service Unavailable", "provider-echoed-secret-value");
        let message = pull(&base, "t", "p").await.unwrap_err().to_string();
        assert!(
            !message.contains("provider-echoed-secret-value"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn pull_returns_blob_and_version_and_scopes_by_project() {
        let (base, request) = serve_once("200 OK", r#"{"encrypted_blob":"abc","version":3}"#);
        let pulled = pull(&base, "test-bearer", "proj-9").await.unwrap().unwrap();
        assert_eq!((pulled.encrypted_blob.as_str(), pulled.version), ("abc", 3));
        let request = request.join().unwrap();
        assert!(request.starts_with("GET /vault/pull?project_id=proj-9 "));
    }

    #[tokio::test]
    async fn pull_404_means_nothing_stored_not_an_error() {
        let (base, _) = serve_once("404 Not Found", "{}");
        assert!(pull(&base, "t", "p").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn pull_rejects_malformed_success_body() {
        let (base, _) = serve_once("200 OK", "not json");
        let message = pull(&base, "t", "p").await.unwrap_err().to_string();
        assert!(message.contains("invalid JSON"), "{message}");
    }

    #[tokio::test]
    async fn unreachable_server_is_a_connect_failure_with_status_zero() {
        // Bind then drop to obtain a port nothing listens on.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        match pull(&format!("http://127.0.0.1:{port}"), "t", "p")
            .await
            .unwrap_err()
        {
            PhantomError::CloudError { status, .. } => assert_eq!(status, 0),
            other => panic!("expected CloudError, got {other:?}"),
        }
    }
}
