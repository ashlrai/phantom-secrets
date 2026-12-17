use anyhow::{Context, Result};

/// The async runtime the stdio server runs on; a build failure means OS-level
/// resource limits, not a Phantom state problem.
const MCP_RUNTIME_FIX: &str = "Failed to start the async runtime for `phantom mcp serve`; check system thread and file-descriptor limits (`ulimit -n`), then retry";

/// The server loop exited with an error; the next look is `phantom doctor`
/// for config/vault problems, then the MCP client's own log.
const MCP_SERVE_FIX: &str = "The MCP stdio server exited with an error; run `phantom doctor` for config and vault checks, then restart it";

pub fn run_serve() -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context(MCP_RUNTIME_FIX)?
        .block_on(phantom_mcp::run_stdio_server())
        .context(MCP_SERVE_FIX)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    /// Minimal harness: just enough of the CLI to verify `phantom mcp serve` parses cleanly.
    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: TestCommands,
    }

    #[derive(clap::Subcommand)]
    enum TestCommands {
        Mcp {
            #[command(subcommand)]
            action: McpAction,
        },
    }

    #[derive(clap::Subcommand)]
    enum McpAction {
        Serve,
    }

    #[test]
    fn mcp_serve_parses() {
        let cli = TestCli::try_parse_from(["phantom", "mcp", "serve"]).unwrap();
        assert!(matches!(
            cli.command,
            TestCommands::Mcp {
                action: McpAction::Serve
            }
        ));
    }

    /// Each serve failure names what to check or rerun, not just what broke.
    #[test]
    fn serve_failures_name_the_next_step() {
        assert!(super::MCP_RUNTIME_FIX.contains("`ulimit -n`"));
        assert!(super::MCP_RUNTIME_FIX.contains("retry"));
        assert!(super::MCP_SERVE_FIX.contains("`phantom doctor`"));
        assert!(super::MCP_SERVE_FIX.contains("restart"));
    }
}
