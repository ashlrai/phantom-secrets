use std::io::Read;
use std::time::Duration;

use zeroize::Zeroizing;

pub(crate) const MAX_PROVIDER_RESPONSE_BYTES: usize = 1024 * 1024;

pub(crate) fn async_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| "provider HTTP client could not be initialized".to_string())
}

pub(crate) fn blocking_client(timeout: Duration) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .timeout(timeout)
        .user_agent("phantom-secrets-validator/0.1")
        .build()
        .map_err(|_| "provider HTTP client could not be initialized".to_string())
}

/// Why a capped body read stopped. Neither variant carries body bytes, so a
/// caller's error can never echo what the server sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CappedBodyError {
    TooLarge,
    Unreadable,
}

/// Read an async response body of at most `limit` bytes into zeroizing memory.
/// A declared `Content-Length` over the limit is refused before any body byte
/// is read; an undeclared (chunked) body is refused as soon as it passes the
/// limit, so an endless stream never grows memory past `limit`.
pub(crate) async fn read_capped_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, CappedBodyError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(CappedBodyError::TooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| CappedBodyError::Unreadable)?
    {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(CappedBodyError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn provider_body_error(error: CappedBodyError, operation: &str) -> String {
    match error {
        CappedBodyError::TooLarge => {
            format!("{operation} response exceeded the {MAX_PROVIDER_RESPONSE_BYTES}-byte limit")
        }
        CappedBodyError::Unreadable => format!("{operation} response could not be read"),
    }
}

pub(crate) async fn read_bounded_response(
    response: reqwest::Response,
    operation: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    read_capped_body(response, MAX_PROVIDER_RESPONSE_BYTES)
        .await
        .map_err(|error| provider_body_error(error, operation))
}

pub(crate) fn read_bounded_blocking_response(
    response: reqwest::blocking::Response,
    operation: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_PROVIDER_RESPONSE_BYTES as u64)
    {
        return Err(provider_body_error(CappedBodyError::TooLarge, operation));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    response
        .take((MAX_PROVIDER_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| provider_body_error(CappedBodyError::Unreadable, operation))?;
    if bytes.len() > MAX_PROVIDER_RESPONSE_BYTES {
        return Err(provider_body_error(CappedBodyError::TooLarge, operation));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_http::test_http::{
        chunked_reply, length_reply, serve_raw_once, unused_local_listener,
    };

    const ECHO: &str = "provider-echoed-secret-value";

    #[tokio::test]
    async fn async_reader_returns_a_body_at_the_limit() {
        let body = "a".repeat(MAX_PROVIDER_RESPONSE_BYTES);
        let (base, _) = serve_raw_once(length_reply("200 OK", body.as_bytes()));
        let response = reqwest::get(&base).await.unwrap();
        let bytes = read_bounded_response(response, "Vercel pull")
            .await
            .unwrap();
        assert_eq!(bytes.len(), MAX_PROVIDER_RESPONSE_BYTES);
    }

    #[tokio::test]
    async fn async_reader_refuses_a_declared_oversize_body_by_name_only() {
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_PROVIDER_RESPONSE_BYTES + 1
        )
        .into_bytes();
        reply.extend_from_slice(ECHO.as_bytes());
        let (base, _) = serve_raw_once(reply);
        let response = reqwest::get(&base).await.unwrap();
        let error = read_bounded_response(response, "Vercel pull")
            .await
            .unwrap_err();
        assert_eq!(
            error,
            format!("Vercel pull response exceeded the {MAX_PROVIDER_RESPONSE_BYTES}-byte limit")
        );
    }

    #[tokio::test]
    async fn async_reader_refuses_an_undeclared_body_that_passes_the_limit() {
        // Chunked: no Content-Length, so only the running total can stop it.
        let body = ECHO.repeat(MAX_PROVIDER_RESPONSE_BYTES / ECHO.len() + 1);
        let (base, _) = serve_raw_once(chunked_reply("200 OK", body.as_bytes(), 64 * 1024));
        let response = reqwest::get(&base).await.unwrap();
        assert!(response.content_length().is_none());
        let error = read_bounded_response(response, "Railway pull")
            .await
            .unwrap_err();
        assert!(
            error.starts_with("Railway pull response exceeded"),
            "{error}"
        );
        assert!(!error.contains(ECHO));
    }

    #[test]
    fn blocking_reader_returns_a_body_at_the_limit_and_refuses_one_byte_more() {
        let body = "b".repeat(MAX_PROVIDER_RESPONSE_BYTES);
        let (base, _) = serve_raw_once(length_reply("200 OK", body.as_bytes()));
        let response = reqwest::blocking::get(&base).unwrap();
        let bytes = read_bounded_blocking_response(response, "GitHub API").unwrap();
        assert_eq!(bytes.len(), MAX_PROVIDER_RESPONSE_BYTES);

        let body = ECHO.repeat(MAX_PROVIDER_RESPONSE_BYTES / ECHO.len() + 1);
        let (base, _) = serve_raw_once(chunked_reply("200 OK", body.as_bytes(), 64 * 1024));
        let response = reqwest::blocking::get(&base).unwrap();
        let error = read_bounded_blocking_response(response, "GitHub API").unwrap_err();
        assert_eq!(
            error,
            format!("GitHub API response exceeded the {MAX_PROVIDER_RESPONSE_BYTES}-byte limit")
        );
    }

    #[test]
    fn blocking_reader_refuses_a_declared_oversize_body() {
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_PROVIDER_RESPONSE_BYTES + 1
        );
        let (base, _) = serve_raw_once(reply.into_bytes());
        let response = reqwest::blocking::get(&base).unwrap();
        let error = read_bounded_blocking_response(response, "GitHub API").unwrap_err();
        assert!(error.contains("exceeded"), "{error}");
    }

    /// Provider credentials travel only over TLS: both clients refuse a
    /// plaintext URL before opening a connection.
    #[tokio::test]
    async fn provider_clients_never_connect_to_plaintext_http() {
        let (listener, base) = unused_local_listener();
        assert!(async_client().unwrap().get(&base).send().await.is_err());
        let blocking_base = base.clone();
        std::thread::spawn(move || {
            assert!(blocking_client(Duration::from_secs(2))
                .unwrap()
                .get(&blocking_base)
                .send()
                .is_err());
        })
        .join()
        .unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "an https-only provider client connected to a plaintext listener"
        );
    }
}
