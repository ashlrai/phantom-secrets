# Agent quickstart

One path for an agent: install, run the commands below from the project directory, then restart the AI client. The site's agent console shows the same commands. No command here prints a secret value.

## Install

On macOS, Linux, and Windows, install both binaries from the checksum-verified `v0.8.11` archive using the [README instructions](../README.md#exact-v0811-github-assets). The Homebrew formula serves `v0.8.24` (observed 2026-12-18); the older `v0.7.9` formula's `agent doctor` does not accept `--json`. Use the release archive for the commands below. Each package channel and its dated evidence are in [distribution status](distribution-status.md).

## Commands

<!-- agent-quickstart:start -->
```bash
phantom init
phantom status --json
phantom list --json
phantom agent doctor --json
phantom setup --client claude
phantom setup --client cursor
phantom setup --client codex
phantom check
phantom why OPENAI_API_KEY --json
```
<!-- agent-quickstart:end -->

- `phantom init` moves secrets from `.env` into the vault and leaves `phm_` placeholders.
- `phantom setup --client` wires the MCP server into one AI client. Run only the line for your client; `windsurf` and `gemini` also work.
- `phantom status --json` reports project state. `phantom list --json` reports secret names only.
- `phantom agent doctor --json` is the value-free readiness check.
- `phantom check` reports secrets that are still unprotected.
- `phantom why OPENAI_API_KEY --json` explains one name. An `exec.delivery` of `no_route` means no built-in proxy route injects it.

## MCP files

`phantom setup` writes these for you, with the absolute path of the binary it found in `command`. They are shown so you can check the result.

Claude Code (project `.mcp.json`), Cursor (`~/.cursor/mcp.json`), Windsurf (`~/.codeium/windsurf/mcp_config.json`), and Gemini CLI (`~/.gemini/settings.json`, under `mcpServers`):

```json
{
  "mcpServers": {
    "phantom": {
      "command": "phantom",
      "args": ["mcp", "serve"]
    }
  }
}
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.phantom]
command = "phantom"
args = ["mcp", "serve"]
```

Restart the client, then ask it to call `phantom_status` and `phantom_list_secrets`. Do not ask it to reveal values.

Effectful MCP tools stay off unless the operator sets `PHANTOM_MCP_EFFECTS=trusted-terminal` outside the agent and approves each pending call with `phantom mcp-approve`. `phantom agent status --json` shows the approval state without nonces or values.

## Read next

- [llms.txt](llms.txt) (compact) and [llms-full.txt](llms-full.txt) (full)
- [Claude Code](claude-code.md), [Cursor](cursor.md), [Codex](codex.md), [Windsurf](windsurf.md), [Gemini CLI](gemini-cli.md)
