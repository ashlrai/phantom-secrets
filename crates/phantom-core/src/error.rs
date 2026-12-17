use thiserror::Error;

#[derive(Error, Debug)]
pub enum PhantomError {
    #[error("No Phantom project config at {0}. This directory is not set up yet: run `phantom init` (or `phantom init --empty` for a project with no .env), or cd to the project that has a .phantom.toml.")]
    ConfigNotFound(String),

    #[error("Invalid Phantom config: {0}. Fix .phantom.toml at the position named, then run `phantom doctor` to re-check it.")]
    ConfigParseError(String),

    #[error("Cannot parse the .env file: {0}. Use one KEY=value per line, fix the line named, then re-run the command.")]
    DotenvParseError(String),

    #[error("No .env file at {0}. Create one with KEY=value lines, or run `phantom init --empty` to start without one.")]
    DotenvNotFound(String),

    #[error("Secret not found: {0}. Names are case-sensitive and per project: run `phantom list` to see what is stored, or `phantom add {0} --stdin` to store it.")]
    SecretNotFound(String),

    #[error("Secret already exists: {0}. Nothing was overwritten; to replace it, run `phantom remove {0}` and then `phantom add {0} --stdin`.")]
    SecretAlreadyExists(String),

    #[error("Vault error: {0}. Run `phantom doctor` for a value-free diagnosis.")]
    VaultError(String),

    #[error(
        "Not signed in to Phantom Cloud, or your session expired. Run `phantom login`, then retry."
    )]
    AuthRequired,

    #[error("Phantom Cloud sign-in failed: {0}. Check your network and proxy settings, then run `phantom login` again.")]
    AuthError(String),

    #[error("Phantom Cloud error (HTTP {status}): {message}. {}", cloud_status_hint(.status))]
    CloudError { status: u16, message: String },

    #[error("This needs the Pro plan, and your account is on a different one. Upgrade at https://phm.dev/pricing, then retry.")]
    PlanRequired,

    #[error("Cloud copy changed since your last sync (yours is version {local}, the cloud has {remote}). Run `phantom cloud pull` to merge it, then push again.")]
    VersionConflict { local: u64, remote: u64 },

    #[error("IO error: {err}. {hint}", err = .0, hint = io_hint(.0))]
    Io(#[from] std::io::Error),

    /// Catch-all for high-level flows that need to surface a contextual
    /// message but don't fit any of the typed variants above. Use
    /// sparingly — prefer a typed variant when one exists.
    #[error("{0}")]
    Other(String),
}

/// The next step when encrypted data or a key share uses a format this build
/// cannot read: it came from a newer Phantom.
pub const NEWER_FORMAT_STEP: &str =
    "it was written by a newer Phantom; run `phantom upgrade --check-only` to see the update for this install, then retry";

/// The next step for a Phantom Cloud HTTP status. Never includes response text.
fn cloud_status_hint(status: &u16) -> &'static str {
    match *status {
        0 => "The HTTP client could not start; check your network and proxy settings, then retry.",
        429 => "Too many requests; wait a minute, then retry.",
        500..=599 => "Phantom Cloud had a server problem; retry in a minute, and if it persists check https://phm.dev for status.",
        _ => "Run `phantom login` to refresh your session; if it persists, run `phantom doctor`.",
    }
}

/// The next step for a file-system failure. Never includes the path or any
/// file content: the OS error already names the cause.
fn io_hint(error: &std::io::Error) -> &'static str {
    use std::io::ErrorKind::*;
    match error.kind() {
        NotFound => "A file or directory Phantom needs is missing; run `phantom doctor` to see which, or `phantom init` if this project is not set up.",
        PermissionDenied => "Phantom cannot access a file it needs; check ownership and permissions on ~/.phantom and the project directory (`ls -ld ~/.phantom .`), then retry.",
        StorageFull | QuotaExceeded => "The disk is full or over quota; free some space, then retry.",
        ReadOnlyFilesystem => "The file system is read-only; run from a writable directory or remount it, then retry.",
        _ => "Run `phantom doctor` for a value-free diagnosis, then retry.",
    }
}

/// A JSON diagnostic that cannot quote plaintext from the input. Do not attach
/// the original serde error as a source: anyhow's alternate Display and Debug
/// render every source in the chain.
pub fn value_blind_json_error(error: &serde_json::Error) -> String {
    format!(
        "JSON {:?} error at line {}, column {}",
        error.classify(),
        error.line(),
        error.column()
    )
}

pub type Result<T> = std::result::Result<T, PhantomError>;

impl PhantomError {
    /// A short, value-free class for a Phantom Cloud request failure that is
    /// not an auth rejection, so a network or server fault is not reported as
    /// an expired login. It never includes the error's message text.
    pub fn cloud_failure_class(&self) -> String {
        match self {
            PhantomError::AuthError(_) => "could not reach Phantom Cloud".to_string(),
            PhantomError::CloudError { status: 0, .. } => {
                "could not reach Phantom Cloud: HTTP client unavailable".to_string()
            }
            PhantomError::CloudError { status, .. } if (200..300).contains(status) => {
                format!("unexpected response from Phantom Cloud, HTTP {status}")
            }
            PhantomError::CloudError { status, .. } if *status >= 500 => {
                format!("Phantom Cloud server error, HTTP {status}")
            }
            PhantomError::CloudError { status, .. } => {
                format!("Phantom Cloud refused the request, HTTP {status}")
            }
            _ => "Phantom Cloud request failed".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_and_auth_errors_name_a_next_step() {
        use std::io::{Error, ErrorKind};
        let cases = [
            (ErrorKind::NotFound, "phantom doctor"),
            (ErrorKind::PermissionDenied, "ls -ld ~/.phantom"),
            (ErrorKind::StorageFull, "free some space"),
            (ErrorKind::ReadOnlyFilesystem, "read-only"),
            (ErrorKind::Other, "phantom doctor"),
        ];
        for (kind, needle) in cases {
            let text = PhantomError::from(Error::from(kind)).to_string();
            assert!(text.starts_with("IO error: "), "{text}");
            assert!(text.contains(needle), "{text}");
        }
        let auth = PhantomError::AuthError("timed out".into()).to_string();
        assert!(
            auth.contains("timed out") && auth.contains("`phantom login`"),
            "{auth}"
        );
    }

    #[test]
    fn cloud_failure_class_names_the_failure_without_its_message() {
        let cases = [
            (
                PhantomError::AuthError("connection refused by host".to_string()),
                "could not reach Phantom Cloud",
            ),
            (
                PhantomError::CloudError {
                    status: 0,
                    message: "client build failed".to_string(),
                },
                "could not reach Phantom Cloud: HTTP client unavailable",
            ),
            (
                PhantomError::CloudError {
                    status: 200,
                    message: "response was invalid JSON".to_string(),
                },
                "unexpected response from Phantom Cloud, HTTP 200",
            ),
            (
                PhantomError::CloudError {
                    status: 502,
                    message: "bad gateway".to_string(),
                },
                "Phantom Cloud server error, HTTP 502",
            ),
            (
                PhantomError::CloudError {
                    status: 403,
                    message: "forbidden".to_string(),
                },
                "Phantom Cloud refused the request, HTTP 403",
            ),
            (
                PhantomError::Other("something odd".to_string()),
                "Phantom Cloud request failed",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.cloud_failure_class(), expected);
        }
    }

    #[test]
    fn user_visible_errors_name_the_next_command() {
        let cases: Vec<(PhantomError, &str)> = vec![
            (
                PhantomError::ConfigNotFound("/p/.phantom.toml".into()),
                "`phantom init`",
            ),
            (
                PhantomError::ConfigParseError("line 3".into()),
                "`phantom doctor`",
            ),
            (PhantomError::DotenvParseError("line 2".into()), "KEY=value"),
            (
                PhantomError::DotenvNotFound("/p/.env".into()),
                "`phantom init --empty`",
            ),
            (
                PhantomError::SecretNotFound("OPENAI_API_KEY".into()),
                "`phantom list`",
            ),
            (
                PhantomError::SecretNotFound("OPENAI_API_KEY".into()),
                "`phantom add OPENAI_API_KEY --stdin`",
            ),
            (
                PhantomError::SecretAlreadyExists("K".into()),
                "`phantom remove K`",
            ),
            (
                PhantomError::VaultError("locked".into()),
                "`phantom doctor`",
            ),
            (PhantomError::AuthRequired, "`phantom login`"),
            (PhantomError::PlanRequired, "https://phm.dev/pricing"),
            (
                PhantomError::VersionConflict {
                    local: 1,
                    remote: 2,
                },
                "`phantom cloud pull`",
            ),
            (
                PhantomError::CloudError {
                    status: 429,
                    message: "slow".into(),
                },
                "wait a minute",
            ),
            (
                PhantomError::CloudError {
                    status: 503,
                    message: "x".into(),
                },
                "retry in a minute",
            ),
            (
                PhantomError::CloudError {
                    status: 403,
                    message: "x".into(),
                },
                "`phantom login`",
            ),
            (
                PhantomError::CloudError {
                    status: 0,
                    message: "x".into(),
                },
                "network",
            ),
        ];
        for (error, expected) in cases {
            let message = error.to_string();
            assert!(message.contains(expected), "{message:?} lacks {expected:?}");
            assert!(!message.contains("\n"), "single line: {message:?}");
        }
    }
}
