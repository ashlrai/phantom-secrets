//! A deliberately narrow Git credential helper. This is a plaintext handoff
//! to Git, outside the value-blind proxy boundary. Pipe checks prevent common
//! accidental disclosure, but cannot authenticate the reader of that pipe.
use anyhow::{bail, Context, Result};
use std::io::{BufRead, IsTerminal, Read, Write};
use zeroize::Zeroizing;

const MAX_INPUT: usize = 64 * 1024;

/// The one-time wiring that makes Git, not a person, invoke this helper.
const WIRING: &str =
    "git config --local credential.https://github.com.helper '!phantom git-credential'";

/// A request this helper will not parse. Git itself always sends complete,
/// expanded `key=value` lines, so a malformed one means a script or another
/// helper is calling `phantom git-credential` directly.
fn malformed_request(reason: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "Git credential request refused: {reason}. No vault was opened and no credential was sent. \
         This helper only answers Git's own expanded requests (`protocol=https` and `host=github.com` \
         lines); let Git call it by wiring it once with `{WIRING}`, and check \
         `git config --show-origin --get-regexp '^credential'` for a helper or script that rewrites the request"
    )
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Operation {
    Get,
    Store,
    Erase,
}

pub fn run(operation: Operation, secret: &str) -> Result<()> {
    // Never consume Git's store payload: it may contain plaintext credentials.
    if !matches!(operation, Operation::Get) {
        return Ok(());
    }
    if std::io::stdout().is_terminal() || !stdout_is_pipe()? {
        bail!("git-credential requires stdout to be a pipe to Git. `phantom git-credential` is a credential helper Git invokes, not a standalone command; wire it once with `{WIRING}`, then fetch/push against github.com (see docs/git-credential.md)");
    }
    if !github_request(std::io::stdin().lock())? {
        return Ok(());
    }
    let project = crate::util::project_dir()?;
    let config = crate::util::load_project_config(&project)?;
    let vault = crate::util::open_vault(config.local_project_id())?;
    gate_credential(
        &config,
        vault.as_ref(),
        secret,
        phantom_core::clock::now_unix(),
    )?;
    phantom_core::audit::log_result("vault.git_credential", Some(secret))
        .with_context(|| {
            format!(
                "Git credential refused: its audit event could not be written, so no credential was sent. {}",
                phantom_core::audit::REQUIRED_WRITE_FIX
            )
        })?;
    let value =
        crate::util::retrieve_secret(vault.as_ref(), config.local_project_id(), secret, || {
            "Git credential unavailable in project vault".to_owned()
        })?;
    write_credential(std::io::stdout().lock(), &value)
}

fn gate_credential(
    config: &phantom_core::config::PhantomConfig,
    vault: &dyn phantom_vault::VaultBackend,
    secret: &str,
    now: u64,
) -> Result<()> {
    super::rotation_gate::enforce_lifecycle_on_propagation(
        config,
        vault,
        [secret],
        "supply Git credentials",
        "Verify the secret lifecycle before retrying.",
        "No credential was emitted.",
        now,
    )
}

#[cfg(unix)]
fn stdout_is_pipe() -> Result<bool> {
    use std::os::fd::AsRawFd;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes stat on success; stdout's borrowed fd stays live.
    if unsafe { libc::fstat(std::io::stdout().as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        bail!("Cannot verify Git credential output pipe; `phantom git-credential` must run under Git as a credential helper (see docs/git-credential.md)");
    }
    // SAFETY: successful fstat initialized the structure.
    Ok(unsafe { stat.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFIFO)
}

#[cfg(windows)]
fn stdout_is_pipe() -> Result<bool> {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        #[link_name = "GetFileType"]
        fn get_file_type(handle: *mut std::ffi::c_void) -> u32;
    }
    // SAFETY: the borrowed stdout handle stays live for this query.
    Ok(unsafe { get_file_type(std::io::stdout().as_raw_handle()) } == 3) // FILE_TYPE_PIPE
}

#[cfg(not(any(unix, windows)))]
fn stdout_is_pipe() -> Result<bool> {
    // Fail closed until a platform-specific pipe check is available.
    Ok(false)
}

/// Strict, bounded Git protocol parsing. Reject ambiguous destinations before
/// opening any vault. Unknown fields never override the host; unexpanded URLs are refused.
fn github_request(mut input: impl BufRead) -> Result<bool> {
    let mut protocol = None;
    let mut host = None;
    let mut total = 0;
    loop {
        let mut line = Zeroizing::new(Vec::new());
        let count = input
            .by_ref()
            .take((MAX_INPUT + 1 - total) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|_| malformed_request("its input could not be read"))?;
        total += count;
        if total > MAX_INPUT {
            return Err(malformed_request("it is larger than 64 KiB"));
        }
        // Git terminates helper input with EOF; standalone callers may use
        // a blank line. Require complete lines in either case.
        if count == 0 {
            break;
        }
        if line.last() != Some(&b'\n') {
            return Err(malformed_request("its last line has no newline"));
        }
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            break;
        }
        let text =
            std::str::from_utf8(&line).map_err(|_| malformed_request("a line is not UTF-8"))?;
        if text.chars().any(char::is_control) {
            return Err(malformed_request("a line contains a control character"));
        }
        let (key, value) = text
            .split_once('=')
            .ok_or_else(|| malformed_request("a line is not `key=value`"))?;
        let target = match key {
            "protocol" => &mut protocol,
            "host" => &mut host,
            // A URL is not part of the helper protocol's expanded destination.
            "url" => {
                return Err(malformed_request(
                    "it sends `url=` instead of `protocol=` and `host=`",
                ))
            }
            _ => continue,
        };
        if target.is_some() {
            return Err(malformed_request("it names `protocol` or `host` twice"));
        }
        *target = Some(value.to_owned());
    }
    Ok(protocol.as_deref() == Some("https") && host.as_deref() == Some("github.com"))
}

/// Value-free: the I/O error is dropped because nothing about it helps and a
/// future writer could echo what it was given.
const WRITE_FAILED: &str = "Failed to write Git credential response: the reader closed the pipe before the credential was sent. Nothing was written to disk; rerun the Git command (`git fetch` or `git push`)";

fn write_credential(mut output: impl Write, value: &str) -> Result<()> {
    if value.is_empty() || value.chars().any(char::is_control) {
        bail!("Vault credential cannot be encoded in the Git credential protocol; re-store it from a trusted terminal with `phantom add <NAME> --stdin`");
    }
    output
        .write_all(b"username=x-access-token\npassword=")
        .and_then(|()| output.write_all(value.as_bytes()))
        .and_then(|()| output.write_all(b"\n\n"))
        .and_then(|()| output.flush())
        .map_err(|_| anyhow::anyhow!("{WRITE_FAILED}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A user who runs `phantom git-credential` by hand gets the wiring
    /// command and the doc, not a bare "pipe required" refusal. The wiring
    /// must name the real subcommand: Git runs it verbatim.
    #[test]
    fn helper_misuse_names_the_git_wiring() {
        assert_eq!(
            WIRING,
            "git config --local credential.https://github.com.helper '!phantom git-credential'"
        );
        let doc = include_str!("../../../../docs/git-credential.md");
        assert!(doc.contains(WIRING), "wiring drifted from the doc");
        let source = include_str!("git_credential.rs");
        assert!(source.contains("wire it once with `{WIRING}`"));
        assert!(source.contains("docs/git-credential.md"));
        assert!(!source.contains(concat!("phantom", " n`")));
    }

    /// Each malformed request says why it was refused, that nothing left the
    /// vault, and how to let Git make the request instead.
    #[test]
    fn malformed_requests_name_the_cause_and_the_wiring() {
        for (request, reason) in [
            (
                &b"protocol=https\nhost=github.com\nhost=evil\n\n"[..],
                "twice",
            ),
            (b"url=https://github.com\n\n", "`url=`"),
            (b"host\n\n", "not `key=value`"),
            (b"host=github.com\0\n\n", "control character"),
            (b"protocol=https\nhost=github.com", "no newline"),
            (b"host=\xff\n\n", "not UTF-8"),
        ] {
            let error = github_request(request).unwrap_err().to_string();
            assert!(
                error.starts_with("Git credential request refused: "),
                "{error}"
            );
            assert!(error.contains(reason), "{error}");
            assert!(error.contains("no credential was sent"), "{error}");
            assert!(error.contains(WIRING), "{error}");
        }
        let error = github_request(vec![b'x'; MAX_INPUT + 1].as_slice())
            .unwrap_err()
            .to_string();
        assert!(error.contains("larger than 64 KiB"), "{error}");
    }

    /// A stored value that cannot ride the credential protocol names how to
    /// re-store it.
    #[test]
    fn unencodable_credential_names_the_restore_command() {
        let mut output = Vec::new();
        let error = write_credential(&mut output, "fake\npassword=injected")
            .unwrap_err()
            .to_string();
        assert!(error.contains("`phantom add <NAME> --stdin`"), "{error}");
    }

    #[test]
    fn lifecycle_gate_refuses_overdue_credentials() {
        use crate::commands::rotation_gate::fixtures::{aged_vault, enforced_config, NOW};
        let dir = tempfile::tempdir().unwrap();
        let vault = aged_vault(&dir, &[("STALE_KEY", 45), ("FRESH_KEY", 1)]);
        let config = enforced_config(&["STALE_KEY", "FRESH_KEY"]);
        assert!(gate_credential(&config, &vault, "STALE_KEY", NOW).is_err());
        assert!(gate_credential(&config, &vault, "FRESH_KEY", NOW).is_ok());
        use phantom_vault::VaultBackend;
        vault
            .set_metadata(
                "FRESH_KEY",
                phantom_vault::SecretMetadata {
                    created_at: Some(NOW),
                    vault_mode: phantom_vault::metadata::VaultMode::ReadOnly,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(gate_credential(&config, &vault, "FRESH_KEY", NOW).is_err());
    }

    #[test]
    fn only_exact_https_github_is_eligible() {
        for host in [
            "github.com",
            "github.com:443",
            "github.com.evil",
            "evil@github.com",
            "GitHub.com",
            "github.com.",
        ] {
            for protocol in ["https", "http", "ssh", ""] {
                let request = format!("protocol={protocol}\nhost={host}\npath=org/repo.git\n\n");
                assert_eq!(
                    github_request(request.as_bytes()).unwrap(),
                    host == "github.com" && protocol == "https"
                );
            }
        }
        assert!(!github_request(&b"\n"[..]).unwrap());
        assert!(github_request(&b"protocol=https\nhost=github.com\n"[..]).unwrap());
        assert!(github_request(&b"protocol=https\r\nhost=github.com\r\n\r\n"[..]).unwrap());
    }

    #[test]
    fn malformed_ambiguous_and_unbounded_input_is_rejected() {
        for request in [
            "protocol=https\nhost=github.com\nhost=evil\n\n",
            "protocol=https\nprotocol=http\nhost=github.com\n\n",
            "url=https://github.com\n\n",
            "host\n\n",
            "host=github.com\0\n\n",
            "protocol=https\nhost=github.com",
        ] {
            assert!(github_request(request.as_bytes()).is_err());
        }
        assert!(github_request(&b"host=\xff\n\n"[..]).is_err());
        assert!(github_request(vec![b'x'; MAX_INPUT + 1].as_slice()).is_err());
    }

    #[test]
    fn response_is_git_protocol_and_injection_never_emits_bytes() {
        let mut output = Vec::new();
        write_credential(&mut output, "synthetic-fixture").unwrap();
        assert_eq!(
            output,
            b"username=x-access-token\npassword=synthetic-fixture\n\n"
        );
        for value in ["", "fake\npassword=injected", "fake\r", "fake\0"] {
            let mut output = Vec::new();
            assert!(write_credential(&mut output, value).is_err());
            assert!(output.is_empty());
        }
    }

    #[test]
    fn write_errors_are_value_free() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("synthetic-sensitive-error"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let error = write_credential(Broken, "synthetic-fixture")
            .unwrap_err()
            .to_string();
        assert_eq!(error, WRITE_FAILED);
        assert!(!error.contains("synthetic"), "{error}");
        assert!(error.contains("`git fetch`"), "{error}");
    }
}
