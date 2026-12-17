//! Consistent machine-local home-directory resolution.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// Resolve Phantom's machine-local home without accepting relative or
/// drive-relative environment overrides.
///
/// In particular, a native Windows process must not interpret an MSYS path
/// such as `/c/Users/name` relative to its current drive. A native absolute
/// `HOME` remains the first choice so callers and tests can intentionally
/// isolate Phantom; otherwise `USERPROFILE` and the platform resolver follow.
pub fn home_dir() -> io::Result<PathBuf> {
    resolve_home_dir(None)
}

/// Resolve the home directory with the operating system's account database as
/// a final fallback. Callers that historically required an explicit process
/// home can use [`home_dir`] to preserve that fail-closed contract.
pub fn home_dir_with_platform_fallback() -> io::Result<PathBuf> {
    resolve_home_dir(dirs::home_dir())
}

fn resolve_home_dir(platform_fallback: Option<PathBuf>) -> io::Result<PathBuf> {
    select_home_dir(
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
        platform_fallback,
    )
    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cannot resolve home directory"))
}

/// `~/.phantom`, the machine-local state directory holding vaults, scheduler
/// state and reports. Falls back to `./.phantom` when the
/// platform home cannot be resolved so state paths still build.
pub fn phantom_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".phantom")
}

/// The `directories::ProjectDirs` registered for this binary. `None` when the
/// platform cannot resolve one (no home directory, no XDG root).
fn project_dirs() -> Option<directories::ProjectDirs> {
    directories::ProjectDirs::from("ai", "phantom", "phantom-secrets")
}

/// Phantom's machine-local app-data root: the operating system's project data
/// directory (for example `~/Library/Application Support/ai.phantom.phantom-secrets`
/// or `~/.local/share/phantom-secrets`) when it resolves; `~/.phantom` under a
/// resolved home otherwise; and the process temp dir's `.phantom` as the last
/// portable answer, so callers that build state paths always get one.
///
/// `ProjectDirs`, `home_dir` and `temp_dir` all consult process-global
/// environment, so callers that mutate it should resolve this under
/// [`crate::PROCESS_ENV_LOCK`].
pub fn app_data_dir() -> PathBuf {
    try_app_data_dir().unwrap_or_else(|| std::env::temp_dir().join(".phantom"))
}

/// [`app_data_dir`] without the temp-dir answer: `None` when neither the
/// platform project dirs nor a home directory resolves. Callers that must
/// not write state outside user-owned directories use this and fail closed.
pub fn try_app_data_dir() -> Option<PathBuf> {
    project_dirs()
        .map(|dirs| dirs.data_dir().to_path_buf())
        .or_else(|| dirs::home_dir().map(|home| home.join(".phantom")))
}

/// The configuration-directory counterpart of [`app_data_dir`]: the operating
/// system's project config directory when it resolves, with the same
/// `~/.phantom`-or-temp fallback.
pub fn app_config_dir() -> PathBuf {
    project_dirs()
        .map(|dirs| dirs.config_dir().to_path_buf())
        .unwrap_or_else(|| {
            dirs::home_dir()
                .unwrap_or_else(std::env::temp_dir)
                .join(".phantom")
        })
}

/// Render `path` as `~/...` when it lies under `home`, joining the
/// home-relative components with `/` on every platform so user-facing and
/// JSON output names the same location identically on Windows and Unix.
/// Returns `None` when `path` is not under `home`.
pub fn tilde_path(path: &Path, home: &Path) -> Option<String> {
    let suffix = path.strip_prefix(home).ok()?;
    let parts: Vec<String> = suffix
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(format!("~/{}", parts.join("/")))
}

/// [`tilde_path`] against [`home_dir_with_platform_fallback`], falling back
/// to the native display of `path` when it is outside the home directory.
pub fn display_home_relative(path: &Path) -> String {
    home_dir_with_platform_fallback()
        .ok()
        .and_then(|home| tilde_path(path, &home))
        .unwrap_or_else(|| path.display().to_string())
}

pub(crate) fn select_home_dir(
    home: Option<OsString>,
    user_profile: Option<OsString>,
    platform_fallback: Option<PathBuf>,
) -> Option<PathBuf> {
    home.into_iter()
        .chain(user_profile)
        .map(PathBuf::from)
        .chain(platform_fallback)
        .find(|path| !path.as_os_str().is_empty() && path.is_absolute())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn selection_prefers_valid_home_and_rejects_relative_overrides() {
        let home = tempdir().unwrap();
        let user_profile = tempdir().unwrap();
        let platform = tempdir().unwrap();

        assert_eq!(
            select_home_dir(
                Some(home.path().as_os_str().to_owned()),
                Some(user_profile.path().as_os_str().to_owned()),
                Some(platform.path().to_path_buf()),
            )
            .unwrap(),
            home.path()
        );
        assert_eq!(
            select_home_dir(
                Some(OsString::from("relative-home")),
                Some(user_profile.path().as_os_str().to_owned()),
                Some(platform.path().to_path_buf()),
            )
            .unwrap(),
            user_profile.path()
        );
    }

    /// An empty or relative override never wins: Phantom would otherwise put
    /// the vault and audit log under whatever directory it was started in.
    /// With nothing absolute left, resolution fails instead of guessing.
    #[test]
    fn unusable_overrides_fall_through_and_nothing_usable_is_none() {
        let user_profile = tempdir().unwrap();
        let platform = tempdir().unwrap();

        assert_eq!(
            select_home_dir(
                Some(OsString::new()),
                Some(user_profile.path().as_os_str().to_owned()),
                Some(platform.path().to_path_buf()),
            )
            .unwrap(),
            user_profile.path()
        );
        for (home, profile) in [
            (Some(OsString::new()), Some(OsString::new())),
            (Some(OsString::from(".")), Some(OsString::from("profile"))),
            (None, None),
        ] {
            assert_eq!(
                select_home_dir(home.clone(), profile.clone(), Some(platform.path().into()))
                    .unwrap(),
                platform.path(),
                "{home:?} {profile:?}"
            );
            assert_eq!(
                select_home_dir(home.clone(), profile.clone(), None),
                None,
                "{home:?} {profile:?}"
            );
        }
        // A relative platform answer is refused too.
        assert_eq!(
            select_home_dir(None, None, Some(PathBuf::from("relative"))),
            None
        );
    }

    #[test]
    fn tilde_path_uses_forward_slashes_under_home() {
        let home = tempdir().unwrap();
        let nested = home.path().join(".gemini").join("settings.json");
        assert_eq!(
            tilde_path(&nested, home.path()).as_deref(),
            Some("~/.gemini/settings.json")
        );
        let deeper = home
            .path()
            .join(".codeium")
            .join("windsurf")
            .join("mcp_config.json");
        assert_eq!(
            tilde_path(&deeper, home.path()).as_deref(),
            Some("~/.codeium/windsurf/mcp_config.json")
        );
        let outside = tempdir().unwrap();
        assert_eq!(
            tilde_path(&outside.path().join("x.json"), home.path()),
            None
        );
        // Prefix matching is by whole components: a sibling whose name
        // merely starts with the home directory's name is not under it.
        let mut sibling = home.path().as_os_str().to_owned();
        sibling.push("-other");
        assert_eq!(
            tilde_path(&PathBuf::from(sibling).join("x.json"), home.path()),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn msys_home_falls_back_to_native_windows_profile() {
        let user_profile = dirs::home_dir().expect("Windows test requires a native home");
        assert_eq!(
            select_home_dir(
                Some(OsString::from("/c/Users/phantom-test")),
                Some(user_profile.clone().into_os_string()),
                None,
            )
            .unwrap(),
            user_profile
        );
    }
}
