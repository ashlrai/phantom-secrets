use anyhow::Result;

pub fn run() -> Result<()> {
    if !crate::util::terminals_attached() {
        anyhow::bail!(
            "`phantom stop` is only a trusted-terminal diagnostic for legacy v0.7.3 state; stdin, stdout, and stderr must all be terminals. Run it from an interactive terminal; to stop a current proxy, press Ctrl-C in the terminal running `phantom start` (a `phantom exec` proxy stops when its command exits)"
        );
    }
    refuse_stop(&std::env::current_dir()?)
}

/// Every outcome of `phantom stop` is a refusal that explains why nothing was
/// stopped or deleted; the legacy record is only ever read.
fn refuse_stop(project_dir: &std::path::Path) -> Result<()> {
    match super::legacy_proxy::inspect(project_dir) {
        super::legacy_proxy::LegacyState::Missing => anyhow::bail!(
            "No legacy v0.7.3 proxy state exists, so there is nothing for `phantom stop` to do. Current proxies run in the foreground: press Ctrl-C in the terminal running `phantom start` (a `phantom exec` proxy stops when its command exits)."
        ),
        super::legacy_proxy::LegacyState::Unsafe(error) => anyhow::bail!(
            "{}",
            super::legacy_proxy::unsafe_state_message("it was left untouched", &error)
        ),
        super::legacy_proxy::LegacyState::Unverified(proxy) => anyhow::bail!(
            "Refusing to stop PID {} because it did not authenticate as the recorded legacy proxy. The record was left untouched. Verify the process is not the recorded proxy, then remove .phantom.pid manually.",
            proxy.pid
        ),
        super::legacy_proxy::LegacyState::Authenticated(proxy) => {
            anyhow::bail!(
                "Authenticated legacy v0.7.3 proxy state exists for PID {}. v0.7.3 did not ship an authenticated remote-shutdown endpoint, so this binary will not kill it or delete .phantom.pid. Stop it with Ctrl-C in its owning v0.7.3 terminal; if that is unavailable, use a checksum-verified v0.7.3 binary from a trusted terminal, or independently verify that no process/listener owns the record before manually removing .phantom.pid.",
                proxy.pid
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_stop_is_refused_with_the_terminal_and_ctrl_c_guidance() {
        // `cargo test` has no attached terminals.
        if crate::util::terminals_attached() {
            return;
        }
        let error = run().unwrap_err().to_string();
        assert!(error.contains("stdin, stdout, and stderr must all be terminals"));
        assert!(error.contains("Ctrl-C"));
    }

    #[test]
    fn no_legacy_state_points_at_ctrl_c_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let error = refuse_stop(dir.path()).unwrap_err().to_string();
        assert!(
            error.contains("nothing for `phantom stop` to do"),
            "{error}"
        );
        assert!(error.contains("Ctrl-C"), "{error}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn malformed_legacy_state_is_refused_and_left_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let record = dir.path().join(".phantom.pid");
        std::fs::write(&record, "not-a-record").unwrap();
        let error = refuse_stop(dir.path()).unwrap_err().to_string();
        assert!(
            error.contains("Unsafe or malformed legacy .phantom.pid state"),
            "{error}"
        );
        assert!(error.contains("`rm .phantom.pid`"), "{error}");
        assert_eq!(std::fs::read_to_string(&record).unwrap(), "not-a-record");
    }

    #[test]
    fn unverified_legacy_record_is_never_acted_on() {
        let dir = tempfile::tempdir().unwrap();
        let record = dir.path().join(".phantom.pid");
        // Well-formed, but no listener owns the port, so it cannot authenticate.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let contents = format!("424242:{port}:{}", "a".repeat(64));
        std::fs::write(&record, &contents).unwrap();
        let error = refuse_stop(dir.path()).unwrap_err().to_string();
        assert!(error.contains("Refusing to stop PID 424242"), "{error}");
        assert!(error.contains("remove .phantom.pid manually"), "{error}");
        assert!(
            !error.contains(&"a".repeat(64)),
            "the session token must not be printed"
        );
        assert_eq!(std::fs::read_to_string(&record).unwrap(), contents);
    }

    #[test]
    fn unsafe_or_unverified_state_names_the_manual_repair() {
        // `include_str!` sees this test's own literals; these strings must
        // also appear in the emitted messages in `legacy_proxy.rs`.
        let source = include_str!("legacy_proxy.rs");
        assert!(source.contains("`rm .phantom.pid`"));
        assert!(source.contains("`ps -p {pid}`"));
        assert!(source.contains("rerun the command"));
        let stop = include_str!("stop.rs");
        assert!(stop.contains("then remove .phantom.pid manually"));
    }

    #[test]
    fn authenticated_legacy_proxy_is_not_killed_and_its_record_is_kept() {
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let record = dir.path().join(".phantom.pid");
        let token = "b".repeat(64);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let contents = format!("{}:{port}:{token}", std::process::id());
        std::fs::write(&record, &contents).unwrap();
        let owner = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = stream.read(&mut request).unwrap();
            let body = r#"{"status":"ok","service":"phantom-proxy"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        let error = refuse_stop(dir.path()).unwrap_err().to_string();
        owner.join().unwrap();
        assert!(
            error.contains("will not kill it or delete .phantom.pid"),
            "{error}"
        );
        assert!(error.contains(&std::process::id().to_string()), "{error}");
        assert!(
            !error.contains(&token),
            "the session token must not be printed"
        );
        assert_eq!(std::fs::read_to_string(&record).unwrap(), contents);
    }
}
