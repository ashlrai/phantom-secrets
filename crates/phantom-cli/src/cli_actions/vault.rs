use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand)]
pub(crate) enum VaultAction {
    /// Copy this Linux project's volatile keyutils vault into Secret Service
    #[command(name = "migrate-linux")]
    MigrateLinux,
    /// Report duplicate and orphaned Phantom keychain items (metadata only; never reads a value)
    Doctor {
        /// Directory to scan for live projects (repeatable; default: $HOME)
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// File of extra historical checkout paths, one per line
        #[arg(long)]
        paths_file: Option<PathBuf>,
        /// How deep to scan each root for .phantom.toml
        #[arg(long, default_value_t = 6)]
        max_depth: usize,
    },
    /// Delete orphaned Phantom keychain items (dry run unless --apply)
    Gc {
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        #[arg(long)]
        paths_file: Option<PathBuf>,
        #[arg(long, default_value_t = 6)]
        max_depth: usize,
        /// Actually delete. Without this, only report what would be deleted.
        #[arg(long)]
        apply: bool,
        /// Also delete namespaces no known checkout maps to (not provably orphaned)
        #[arg(long)]
        include_unmapped: bool,
        /// Append the service and account of every deleted item (never values) to this TSV
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
}
