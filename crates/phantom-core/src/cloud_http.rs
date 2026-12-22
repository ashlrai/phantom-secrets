use crate::error::{PhantomError, Result};
use crate::provider_http::{read_capped_body, CappedBodyError};
use serde::de::DeserializeOwned;
use std::time::Duration;
use zeroize::Zeroizing;

pub(crate) const MAX_PHANTOM_CLOUD_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| PhantomError::CloudError {
            status: 0,
            message: "Failed to initialize the Phantom Cloud HTTP client".to_string(),
        })
}

/// Send one Phantom Cloud request. A transport failure is `status: 0` with a
/// fixed message: reqwest errors can name the URL, so they are never echoed.
pub(crate) async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    request.send().await.map_err(|_| PhantomError::CloudError {
        status: 0,
        message: "Failed to connect to Phantom Cloud".to_string(),
    })
}

pub(crate) async fn read_bounded_response(
    response: reqwest::Response,
    operation: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let status = response.status().as_u16();
    read_capped_body(response, MAX_PHANTOM_CLOUD_RESPONSE_BYTES)
        .await
        .map_err(|error| {
            let reason = match error {
                CappedBodyError::TooLarge => "response exceeded the size limit",
                CappedBodyError::Unreadable => "response body could not be read",
            };
            response_error(status, operation, reason)
        })
}

pub(crate) fn parse_json<T: DeserializeOwned>(
    bytes: &[u8],
    status: u16,
    operation: &str,
) -> Result<T> {
    serde_json::from_slice(bytes)
        .map_err(|_| response_error(status, operation, "response was invalid JSON"))
}

pub(crate) fn response_error(status: u16, operation: &str, reason: &str) -> PhantomError {
    PhantomError::CloudError {
        status,
        message: format!("{operation}: {reason}"),
    }
}

/// One-shot loopback HTTP servers for the cloud, team and provider client
/// tests. Each serves exactly one canned reply and hands back the raw request.
#[cfg(test)]
pub(crate) mod test_http {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    /// A `Content-Length` reply with `body`.
    pub(crate) fn length_reply(status_line: &str, body: &[u8]) -> Vec<u8> {
        let mut reply = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        reply.extend_from_slice(body);
        reply
    }

    /// A chunked reply, so the client never learns the body length up front.
    pub(crate) fn chunked_reply(status_line: &str, body: &[u8], chunk: usize) -> Vec<u8> {
        let mut reply = format!(
            "HTTP/1.1 {status_line}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        for part in body.chunks(chunk) {
            reply.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            reply.extend_from_slice(part);
            reply.extend_from_slice(b"\r\n");
        }
        reply.extend_from_slice(b"0\r\n\r\n");
        reply
    }

    /// Serve `reply` to one connection. Returns the base URL and a handle
    /// yielding the raw request the client sent. Write errors are ignored: a
    /// client that refuses an oversized body may hang up mid-reply.
    pub(crate) fn serve_raw_once(reply: Vec<u8>) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_request(&mut stream);
            let _ = stream.write_all(&reply);
            request
        });
        (base, handle)
    }

    /// Serve `replies` to consecutive connections, one per reply, and hand back
    /// the raw requests in arrival order. For flows that make several calls.
    pub(crate) fn serve_script(replies: Vec<Vec<u8>>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                requests.push(read_request(&mut stream));
                let _ = stream.write_all(&reply);
            }
            requests
        });
        (base, handle)
    }

    /// [`serve_raw_once`] with a JSON `Content-Length` reply.
    pub(crate) fn serve_once(status_line: &str, body: &str) -> (String, JoinHandle<String>) {
        serve_raw_once(length_reply(status_line, body.as_bytes()))
    }

    /// A bound listener nobody accepts on, to prove a client never connected.
    pub(crate) fn unused_local_listener() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        (listener, base)
    }

    /// Read until the headers end and the declared body has arrived.
    pub(crate) fn read_request(stream: &mut std::net::TcpStream) -> String {
        let mut request = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            request.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&request);
            if let Some(split) = text.find("\r\n\r\n") {
                let want = text
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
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
        String::from_utf8_lossy(&request).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::test_http::{chunked_reply, length_reply, serve_raw_once};
    use super::*;

    const ECHO: &str = "provider-echoed-secret-value";

    #[tokio::test]
    async fn rejects_oversized_content_length_without_reading_body() {
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_PHANTOM_CLOUD_RESPONSE_BYTES + 1
        );
        let (base, _) = serve_raw_once(reply.into_bytes());
        let response = reqwest::get(base).await.unwrap();
        let error = read_bounded_response(response, "mock cloud read")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("size limit"));
    }

    #[tokio::test]
    async fn refuses_an_undeclared_body_once_it_passes_the_limit() {
        let body = ECHO.repeat(MAX_PHANTOM_CLOUD_RESPONSE_BYTES / ECHO.len() + 1);
        let (base, _) = serve_raw_once(chunked_reply("200 OK", body.as_bytes(), 256 * 1024));
        let response = reqwest::get(base).await.unwrap();
        match read_bounded_response(response, "Cloud vault pull")
            .await
            .unwrap_err()
        {
            PhantomError::CloudError { status, message } => {
                assert_eq!(status, 200);
                assert_eq!(
                    message,
                    "Cloud vault pull: response exceeded the size limit"
                );
            }
            other => panic!("expected CloudError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn accepts_a_body_of_exactly_the_limit() {
        let body = vec![b'x'; MAX_PHANTOM_CLOUD_RESPONSE_BYTES];
        let (base, _) = serve_raw_once(length_reply("200 OK", &body));
        let response = reqwest::get(base).await.unwrap();
        let bytes = read_bounded_response(response, "Cloud vault pull")
            .await
            .unwrap();
        assert_eq!(bytes.len(), MAX_PHANTOM_CLOUD_RESPONSE_BYTES);
    }

    #[tokio::test]
    async fn a_truncated_body_is_unreadable_and_never_echoed() {
        // The server promises more bytes than it sends, then hangs up.
        let mut reply =
            b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n".to_vec();
        reply.extend_from_slice(ECHO.as_bytes());
        let (base, _) = serve_raw_once(reply);
        let response = reqwest::get(base).await.unwrap();
        let message = read_bounded_response(response, "Team list")
            .await
            .unwrap_err()
            .to_string();
        assert!(message.contains("could not be read"), "{message}");
        assert!(!message.contains(ECHO), "{message}");
    }

    #[test]
    fn parse_errors_never_echo_response_body() {
        let error =
            parse_json::<serde_json::Value>(ECHO.as_bytes(), 502, "mock cloud read").unwrap_err();
        assert!(error.to_string().contains("invalid JSON"));
        assert!(!error.to_string().contains(ECHO));
    }
}
