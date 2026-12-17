use std::io;

use clap::CommandFactory;
use clap_complete::{generate, Shell};

use crate::Cli;

/// Print a shell-completion script for `shell` to stdout.
///
/// The generated script is meant to be sourced from the user's shell rc.
/// See the "Shell completion" section in INTEGRATION.md for the recommended
/// per-shell paths.
pub fn run(shell: Shell) -> anyhow::Result<()> {
    write_script(shell, &mut io::stdout());
    Ok(())
}

fn write_script(shell: Shell, out: &mut dyn io::Write) {
    let mut cmd = Cli::command();
    generate(shell, &mut cmd, "phantom", out);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every shell gets a script bound to the `phantom` command that names
    /// real subcommands, so a rename or a dropped command shows up here.
    #[test]
    fn completion_script_is_bound_to_phantom_and_names_real_subcommands() {
        for (shell, marker) in [
            (Shell::Bash, "_phantom"),
            (Shell::Zsh, "#compdef phantom"),
            (Shell::Fish, "complete -c phantom"),
            (Shell::PowerShell, "Register-ArgumentCompleter"),
            (Shell::Elvish, "phantom"),
        ] {
            let mut out = Vec::new();
            write_script(shell, &mut out);
            let script = String::from_utf8(out).unwrap();
            assert!(script.contains(marker), "{shell:?} lacks {marker:?}");
            for subcommand in ["exec", "init", "doctor"] {
                assert!(script.contains(subcommand), "{shell:?} omits {subcommand}");
            }
        }
    }

    /// The script a user sources must name the binary and its real
    /// subcommands, and must be generated without any project or vault state.
    #[test]
    fn scripts_name_the_binary_and_its_subcommands() {
        for shell in [
            Shell::Bash,
            Shell::Zsh,
            Shell::Fish,
            Shell::PowerShell,
            Shell::Elvish,
        ] {
            let mut out = Vec::new();
            generate(shell, &mut Cli::command(), "phantom", &mut out);
            let script = String::from_utf8(out).unwrap();
            for word in ["phantom", "exec", "init", "doctor", "completion"] {
                assert!(script.contains(word), "{shell:?} script lacks `{word}`");
            }
        }
    }
}
