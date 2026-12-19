/// Environment selector support used by proxy sessions.
use anyhow::Result;

/// Resolve the environment a proxy session serves: the flag when given,
/// otherwise the `.phantom/env` selector, otherwise the default. A thin
/// `anyhow` wrapper over [`phantom_core::env_scope::resolve_env`], the one
/// selector reader: it never follows a symlink and only returns a name
/// [`validate_env_name`] accepts, so it can never address vault entries
/// outside its own `<env>/` namespace.
pub fn effective_env(project_dir: &std::path::Path, flag: Option<&str>) -> Result<String> {
    phantom_core::env_scope::resolve_env(project_dir, flag)
        .map_err(|error| anyhow::anyhow!("{error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_core::env_scope::DEFAULT_ENV;

    #[test]
    fn effective_env_follows_the_selector_and_defaults_when_absent_or_blank() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(effective_env(dir.path(), None).unwrap(), DEFAULT_ENV);
        std::fs::create_dir_all(dir.path().join(".phantom")).unwrap();
        std::fs::write(dir.path().join(".phantom/env"), "staging\n").unwrap();
        assert_eq!(effective_env(dir.path(), None).unwrap(), "staging");
        assert_eq!(effective_env(dir.path(), Some("prod")).unwrap(), "prod");
        std::fs::write(dir.path().join(".phantom/env"), " \n").unwrap();
        assert_eq!(effective_env(dir.path(), None).unwrap(), DEFAULT_ENV);
    }

    #[test]
    fn effective_env_rejects_invalid_names() {
        let dir = tempfile::tempdir().unwrap();
        for bad in ["../prod", "prod/x", "a b", ""] {
            assert!(
                effective_env(dir.path(), Some(bad)).is_err(),
                "flag {bad:?}"
            );
        }
        std::fs::create_dir_all(dir.path().join(".phantom")).unwrap();
        std::fs::write(dir.path().join(".phantom/env"), "../prod\n").unwrap();
        let error = effective_env(dir.path(), None).unwrap_err().to_string();
        assert!(error.contains("Invalid environment name"));
    }

    #[cfg(unix)]
    #[test]
    fn effective_env_does_not_follow_a_symlinked_selector() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".phantom")).unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "prod\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(".phantom/env")).unwrap();
        let error = effective_env(dir.path(), None).unwrap_err().to_string();
        assert!(error.contains("active environment selector"));
    }
}
