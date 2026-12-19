//! Stable checkout identity for machine-local namespaces.
//!
//! Every machine-local namespace (vault items, scheduler state)
//! is keyed by a hash of the canonical checkout directory. Before this module a
//! `git worktree` of a repository hashed to a *different* namespace than the
//! repository it was created from, so each worktree (and each fleet agent
//! worktree) minted its own copy of every secret in the OS keychain.
//!
//! [`checkout_identity_root`] maps a linked worktree back to the main working
//! tree that owns it, so all worktrees of one repository on one machine share
//! one namespace. The mapping is deliberately conservative:
//!
//! * it is derived only from local, untracked git metadata (`.git` file,
//!   `commondir`, and the `worktrees/<name>/gitdir` back-pointer), never from
//!   repository-controlled `.phantom.toml` content;
//! * the back-pointer must name this exact worktree, so a hostile repository
//!   cannot claim to be a worktree of someone else's checkout and select its
//!   namespace;
//! * anything that does not verify falls back to the directory itself.

use std::path::{Path, PathBuf};

/// The directory whose path identifies `dir`'s machine-local namespace.
///
/// For a verified linked worktree this is the main working tree of the
/// repository; for everything else (plain checkouts, clones, non-git
/// directories, bare repositories, unverifiable metadata) it is `dir` itself.
/// `dir` should already be canonical.
pub fn checkout_identity_root(dir: &Path) -> PathBuf {
    main_worktree_of(dir).unwrap_or_else(|| dir.to_path_buf())
}

fn main_worktree_of(dir: &Path) -> Option<PathBuf> {
    let dot_git = dir.join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).ok()?;
    // A main working tree has a `.git` directory; only a linked worktree has a
    // regular `.git` file. Never follow a symlinked `.git`.
    if !meta.file_type().is_file() {
        return None;
    }
    let pointer = std::fs::read_to_string(&dot_git).ok()?;
    let gitdir = pointer.lines().next()?.strip_prefix("gitdir:")?.trim();
    if gitdir.is_empty() {
        return None;
    }
    let gitdir = std::fs::canonicalize(dir.join(gitdir)).ok()?;

    // <common>/worktrees/<name> is the per-worktree admin dir.
    let worktrees_dir = gitdir.parent()?;
    if worktrees_dir.file_name()? != "worktrees" {
        return None;
    }
    let common = std::fs::canonicalize(worktrees_dir.parent()?).ok()?;
    if common.file_name()? != ".git" {
        return None; // bare or separate-git-dir layouts: do not guess.
    }

    // Back-pointer: the admin dir must name this exact worktree. With
    // `git worktree add --relative-paths` it is relative to the admin dir
    // itself, never to the process working directory; joining an absolute
    // back-pointer keeps it as is.
    let back = std::fs::read_to_string(gitdir.join("gitdir")).ok()?;
    let back = std::fs::canonicalize(gitdir.join(back.trim())).ok()?;
    if back != std::fs::canonicalize(&dot_git).ok()? {
        return None;
    }

    let main = common.parent()?.to_path_buf();
    // The owner must itself be a real main working tree.
    let owner_meta = std::fs::symlink_metadata(main.join(".git")).ok()?;
    owner_meta.file_type().is_dir().then_some(main)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make_main(root: &Path) -> PathBuf {
        let main = fs::canonicalize(root).unwrap().join("main");
        fs::create_dir_all(main.join(".git").join("worktrees")).unwrap();
        main
    }

    fn add_worktree(main: &Path, parent: &Path, name: &str) -> PathBuf {
        let wt = parent.join(name);
        let admin = main.join(".git").join("worktrees").join(name);
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(&admin).unwrap();
        fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
        fs::write(
            admin.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        fs::write(admin.join("commondir"), "../..\n").unwrap();
        fs::canonicalize(wt).unwrap()
    }

    #[test]
    fn plain_directory_is_its_own_identity() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap();
        assert_eq!(checkout_identity_root(&dir), dir);
    }

    #[test]
    fn main_working_tree_is_its_own_identity() {
        let tmp = tempfile::TempDir::new().unwrap();
        let main = make_main(tmp.path());
        assert_eq!(checkout_identity_root(&main), main);
    }

    #[test]
    fn linked_worktrees_share_the_main_checkout_identity() {
        let tmp = tempfile::TempDir::new().unwrap();
        let main = make_main(tmp.path());
        let a = add_worktree(&main, &fs::canonicalize(tmp.path()).unwrap(), "wt-a");
        let b = add_worktree(&main, &fs::canonicalize(tmp.path()).unwrap(), "wt-b");
        assert_eq!(checkout_identity_root(&a), main);
        assert_eq!(checkout_identity_root(&b), main);
    }

    #[test]
    fn worktree_claiming_a_checkout_without_a_back_pointer_is_not_remapped() {
        let tmp = tempfile::TempDir::new().unwrap();
        let main = make_main(tmp.path());
        let base = fs::canonicalize(tmp.path()).unwrap();
        // Hostile clone: .git file points at the victim's admin dir, but the
        // victim's admin dir was never created for this path.
        let admin = main.join(".git").join("worktrees").join("victim-admin");
        fs::create_dir_all(&admin).unwrap();
        let other = base.join("other");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
        let other = fs::canonicalize(other).unwrap();
        assert_eq!(checkout_identity_root(&other), other);
        // A back-pointer that names a different worktree is refused too.
        fs::write(
            admin.join("gitdir"),
            format!("{}\n", base.join("elsewhere/.git").display()),
        )
        .unwrap();
        assert_eq!(checkout_identity_root(&other), other);
    }

    #[test]
    fn malformed_git_file_falls_back_to_the_directory() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap();
        fs::write(dir.join(".git"), "not a gitdir pointer\n").unwrap();
        assert_eq!(checkout_identity_root(&dir), dir);
    }

    /// `git worktree add --relative-paths` writes both pointers relative: the
    /// `.git` file to the worktree, the back-pointer to the admin directory.
    #[test]
    fn relative_path_worktrees_share_the_main_checkout_identity() {
        let tmp = tempfile::TempDir::new().unwrap();
        let main = make_main(tmp.path());
        let base = fs::canonicalize(tmp.path()).unwrap();
        let wt = base.join("wt-rel");
        let admin = main.join(".git").join("worktrees").join("wt-rel");
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(&admin).unwrap();
        fs::write(wt.join(".git"), "gitdir: ../main/.git/worktrees/wt-rel\n").unwrap();
        // admin -> worktrees -> .git -> main -> base
        fs::write(admin.join("gitdir"), "../../../../wt-rel/.git\n").unwrap();
        fs::write(admin.join("commondir"), "../..\n").unwrap();
        assert_eq!(checkout_identity_root(&wt), main);

        // A relative back-pointer naming a different worktree is still refused.
        fs::write(admin.join("gitdir"), "../../../../elsewhere/.git\n").unwrap();
        fs::create_dir_all(base.join("elsewhere")).unwrap();
        fs::write(base.join("elsewhere/.git"), "gitdir: x\n").unwrap();
        assert_eq!(checkout_identity_root(&wt), wt);
    }
}
