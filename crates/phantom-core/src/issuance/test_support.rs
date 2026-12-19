//! Shared doubles for consent-engine tests: a browser that records the URLs it
//! was asked to open and a one-shot loopback HTTP stub that records the raw
//! request it received.

use super::browser::BrowserOpener;
use std::sync::{Arc, Mutex};

/// Capturing browser: records every URL `open` was asked to show so a test can
/// assert on the consent request.
pub(crate) struct CapturingBrowser {
    pub(crate) urls: Mutex<Vec<String>>,
}

impl CapturingBrowser {
    pub(crate) fn new() -> Self {
        Self {
            urls: Mutex::new(Vec::new()),
        }
    }
}

impl BrowserOpener for CapturingBrowser {
    fn open(&self, url: &str) -> bool {
        self.urls.lock().unwrap().push(url.to_string());
        true
    }
}

/// Dependency-free single-response HTTP stub on 127.0.0.1:0. Records the raw
/// request text so tests can assert what the engine sent, then closes.
pub(crate) fn spawn_stub(status: u16, body: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_c = seen.clone();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            seen_c
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let resp = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (base, seen)
}
