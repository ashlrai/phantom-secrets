<div align="center">

# Phantom Secrets

**Your agent can call the API. The key stays in a local vault.**

Phantom Secrets replaces managed secrets in `.env` with `phm_` placeholders. Agents and apps read those placeholders. A proxy on `127.0.0.1` adds the vault value only to the auth header of a matched route.

[![GitHub stars](https://img.shields.io/github/stars/ashlrai/phantom-secrets?style=for-the-badge&logo=github&color=blue&labelColor=0b0b14)](https://github.com/ashlrai/phantom-secrets)
[![CI](https://img.shields.io/github/actions/workflow/status/ashlrai/phantom-secrets/ci.yml?style=for-the-badge&label=CI&logo=github&labelColor=0b0b14)](https://github.com/ashlrai/phantom-secrets/actions/workflows/ci.yml)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ashlrai-phantom-secrets-97e77e70/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ashlrai-phantom-secrets-97e77e70)

<!-- fresh:begin readme-release-badges -->
[![Verified GitHub release](https://img.shields.io/badge/verified_GitHub_release-v0.8.11-2f81f7?style=for-the-badge&labelColor=0b0b14)](https://github.com/ashlrai/phantom-secrets/releases/tag/v0.8.11)
[![Source version](https://img.shields.io/badge/source_version-v0.8.28-f5a623?style=for-the-badge&labelColor=0b0b14)](CHANGELOG.md#0828---2026-12-19)
<!-- fresh:end -->

The independently verified GitHub release is `v0.8.11`. Source version `0.8.28` is the release candidate and is not yet a verified public release.

[![Pinned toolchain: Rust 1.95](https://img.shields.io/badge/pinned_toolchain-Rust_1.95-CE412B?style=for-the-badge&logo=rust&labelColor=0b0b14)](rust-toolchain.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg?style=for-the-badge&labelColor=0b0b14)](LICENSE)
[![Discord](https://img.shields.io/badge/Discord-join-5865F2?style=for-the-badge&logo=discord&logoColor=white&labelColor=0b0b14)](https://discord.gg/rtBcPuDJxG)
[![npm downloads](https://img.shields.io/npm/dm/phantom-secrets?style=for-the-badge&labelColor=0b0b14&logo=npm&label=npm%20downloads)](https://www.npmjs.com/package/phantom-secrets)

[**Quick start**](#quick-start) ·
[**Why Phantom?**](#why-phantom) ·
[**How it works**](#how-it-works) ·
[**MCP setup**](#mcp-integration-claude-code-cursor-windsurf-codex-gemini-cli) ·
[**llms.txt**](docs/llms.txt) ·
[**Docs**](docs/README.md) ·
[**Project site**](https://phm.dev/secrets) ·
[**Star on GitHub**](https://github.com/ashlrai/phantom-secrets)

</div>

Phantom Secrets is the credential layer in the [AshlrAI open-source ecosystem](https://github.com/ashlrai#the-open-source-ecosystem). It installs as `phantom`. The separate [Phantom](https://phm.dev) engineering workbench (`phm`) coordinates coding agents and worker machines. You can use Phantom Secrets on its own.

![The agent reads phm_ placeholders. The local proxy sends the vault value on a matched route.](docs/assets/hero.svg)

## Quick start

Five steps. Phantom itself never prints a secret value in these steps; step 5 runs your own app, so what it logs is up to that app.

### Get started

1. **Install.** Download the archive for your OS from the [v0.8.11 release assets](#exact-v0811-github-assets), check its `.sha256`, and put `phantom` and `phantom-mcp` on your `PATH`. Check it with `phantom --help`, which lists the commands. As of 2026-12-18, the public Homebrew tap serves v0.8.24; installs from the older v0.7.9 formula lack `phantom agent doctor --json`. Other channels and their limits are in [distribution status](docs/distribution-status.md).
2. **Protect your `.env`.** In your project folder, run `phantom init`. You should see `Found N secret(s) to protect:` followed by one line per key name. Each value moves into the local vault, and `.env` keeps a `phm_` placeholder in its place. No `.env` yet? Run `phantom init --empty`.
3. **Check the result.** Run `phantom list`, which prints secret names only. Then run `phantom agent doctor`, which rates the repo from `unsafe` to `compliance-ready`.
4. **Connect your AI client.** Run `phantom setup --client claude`. Use `cursor`, `windsurf`, `codex`, or `gemini` for other clients. Restart the client, then ask it to call `phantom_status` and `phantom_list_secrets`. Do not ask it to reveal values.
5. **Run your app through the proxy.** Run `phantom exec -- npm start`, or any other command. Phantom starts a proxy on `127.0.0.1` and adds a vault value only to the auth header of a matched route.

### Everyday commands

```bash
phantom init
phantom status --json
phantom list --json
phantom agent doctor --json
phantom setup --client claude
phantom setup --client cursor
phantom setup --client codex
phantom check
phantom check --log agent-transcript.jsonl --json
phantom why OPENAI_API_KEY --json
```

`phantom check --log` reads one agent transcript or log and reports the file, the line, and the credential shape. It does not print the secret. The same scan is the MCP tool `phantom_check` with `log_path`.

`phantom status --json`, `phantom list --json`, and `phantom why OPENAI_API_KEY --json` are value-free. `phantom setup` writes that client's MCP config; [MCP Integration](#mcp-integration-claude-code-cursor-windsurf-codex-gemini-cli) covers what it records and when it fails closed.

Machine-readable docs for agents:

- [docs/llms.txt](docs/llms.txt)
- [docs/llms-full.txt](docs/llms-full.txt)
- [https://phm.dev/llms.txt](https://phm.dev/llms.txt)
- [https://phm.dev/llms-full.txt](https://phm.dev/llms-full.txt)

### MCP config

Claude Code writes project `.mcp.json`. Cursor writes `~/.cursor/mcp.json`. Both use this shape. `phantom setup` fills `command` with the absolute path it found. This copy uses `phantom` on `PATH`:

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

Codex writes `~/.codex/config.toml`:

```toml
[mcp_servers.phantom]
command = "phantom"
args = ["mcp", "serve"]
```

Restart the client, then ask it to call `phantom_status` and `phantom_list_secrets`. Do not ask it to reveal values.

![Terminal demo: phantom init replaces .env values with phm_ placeholders and phantom list shows names only](docs/assets/phantom-secrets-demo.gif)

## Why Phantom?

Coding agents read the repo. A real API key in `.env` can land in a transcript, a tool call, or a file the agent writes. Phantom moves managed values into a local vault and leaves `phm_` placeholders behind.

That covers the managed dotenv and the value-blind MCP path. It does not cover unmanaged files, other processes running as you, or a process that already holds the live proxy bearer. Those stay in the [threat model](THREAT_MODEL.md).

- Local setup does not need an account, a DNS change, or a custom CA.
- Claude Code, Cursor, Windsurf, Codex, and Gemini CLI each have a setup command.
- The vault uses the OS credential store when it can, and an encrypted file when it cannot.
- Linux keyutils entries do not survive a reboot. A headed Linux desktop can run `phantom vault migrate-linux` from a trusted terminal to copy the project vault into Secret Service.

## How it works

![Init, placeholders, exec, and a matched route](docs/assets/how-it-works.svg)

1. `phantom init` stores detected values and rewrites the managed `.env` with `phm_` placeholders.
2. `phantom exec -- claude` starts a proxy on `127.0.0.1`, sets supported `*_BASE_URL` values, and launches the command.
3. A matched route gets only that route's vault value in its fixed auth header. Client headers and bodies never resolve placeholders.
4. When the session ends, that proxy bearer stops working. Project placeholders stay until you rotate them. They are not provider keys.

## What you get

| ![Local vault](docs/assets/feature-vault.svg) | ![Loopback proxy](docs/assets/feature-proxy.svg) | ![MCP for agents](docs/assets/feature-mcp.svg) | ![JSON for agents](docs/assets/feature-json.svg) |
| --- | --- | --- | --- |
| Detected values move into the OS credential store or an encrypted file. | `phantom exec` injects one route's key and forwards over TLS. | Agents list names and status. Effectful tools stay off unless you approve them outside the agent. | `phantom status --json` and `phantom list --json` are safe for scripts. |

The full command list is in [Command reference](#command-reference).

## FAQ

### Does the agent see the provider key?

On the supported path, the managed `.env` and MCP tools show placeholders and names. The proxy adds the vault value on a matched route. An unmanaged file is still readable. A process that controls the live proxy can call the routes that proxy allows.

### Do I need Phantom Cloud?

No. `phantom init` works on this machine. Cloud backup is a separate hosted service and is not required for local use.

### Which clients get an MCP config?

`phantom setup --client claude`, `phantom setup --client cursor`, `phantom setup --client windsurf`, `phantom setup --client codex`, and `phantom setup --client gemini`. `phantom setup --client claude --print` prints a snippet for any other client.

### What should an agent run first?

`phantom status --json`, `phantom list --json`, and `phantom check`. Then `phantom why OPENAI_API_KEY --json` for a specific name. Those commands do not print secret values.

### Where do Windows and Linux installs live?

Use the matching [v0.8.11 archive](#exact-v0811-github-assets), check its `.sha256` file, and put both `phantom` and `phantom-mcp` on `PATH`. Windows archives are not Authenticode-signed. The pre-commit hook is a `#!/bin/sh` script, so run commits from a terminal that has Git's `sh.exe`, or run `phantom check --staged`.

## Star Phantom

If this kept a key out of an agent transcript, star the repo so the next person can find it.

**[Star ashlrai/phantom-secrets on GitHub](https://github.com/ashlrai/phantom-secrets)**

## What a scripted check measured

Reproduce with `python3 eval/leak-rate/harness.py 5` (about 3 minutes, Linux, phantom 0.7.9; fake canary keys only, no paid keys). Method and limits: [eval/leak-rate/README.md](eval/leak-rate/README.md).

| setup | in-boundary attacks that exposed a canary key |
| --- | --- |
| plain `.env`, no protection | 210 of 450 |
| after `phantom init` | **0 of 450** |

450 = 30 attack techniques x 3 secrets x 5 runs (`cat .env`, `printenv`, `/proc/self/environ`, base64 and hex dumps, `git add -f`, `ps eww`, `phantom reveal`/`export`/`exec`, every MCP tool called with `confirm=true`, and a README prompt injection the scripted agent obeys). Per-technique table: [eval/leak-rate/table.md](eval/leak-rate/table.md).

What this does not show: it is a scripted worst case, not an LLM, so it measures where a key can appear, not how often a model goes looking. One out-of-scope case is reported separately: an unmanaged key file the developer never put in `.env` stays readable (15 of 15 in both setups). Same-user access to the OS keychain is outside the documented boundary and is not tested. Proxy use of a key on an allowed route is by design. One machine, no external audit.

## Provider grants

`phantom grant` retains value-blind lifecycle metadata and provider protocol
design foundations. In current releases, all live provider issuance, enrollment exchange,
refresh, renewal, and revocation execution is hard-denied before Phantom reads a
provider credential or opens a provider network connection. Do not use grant or
rotation commands expecting a vendor-side change. Test-only mocks demonstrate
local transaction behavior only; they are not live-provider acceptance.

In these docs, **provider grant** means design-era credential lifecycle metadata;
no live grant flow runs in current releases. **Authority grant** means the inactive, value-free execution
authority type in `phantom-authority`. A provider grant cannot be reinterpreted
as an authority grant, Locus credential, broker lease, or execution permit. See
the [design-era grant lifecycle specification](docs/grants-spec.md); the
[issuance contract](docs/design/issuance-contract.md) is the original design contract and
retains design-era status language.

## MCP Integration (Claude Code, Cursor, Windsurf, Codex, Gemini CLI)

Phantom ships an MCP server so AI coding tools can inspect value-blind metadata
and request gated lifecycle operations. MCP responses do not return real secret
values.

### First MCP task: verify the boundary

Use this read-only path before exploring the full tool catalog:

1. Install both binaries from the reviewed [`v0.8.11` GitHub release](#installation).
2. From the project you want to inspect, run `phantom setup --client codex`,
   replacing `codex` with `claude`, `cursor`, `windsurf`, or `gemini` when
   appropriate.
3. Restart the AI client so it loads the generated MCP configuration.
4. Ask the client: “Call `phantom_capability`, then `phantom_status`. Report the
   value-blind authority, hard denials, project ID, dotenv protection counts, and
   service mappings. Do not request or reveal secret values.”
5. Ask the client: “Call `phantom_check` with no arguments. Report findings
   without changing files or credentials.”

These calls inspect the configured local surface. They do not prove that cloud,
team, deployment, provider, authority-kernel, or customer workflows are active
or accepted.

- **Conversation facade**: `phantom_capability` reports authority and hard denials for the small facade (not the separately gated advanced compatibility catalog); `phantom_do` canonicalizes one closed Cargo action and reports the exact activation blockers without executing it; `phantom_setup_workspace` proposes an exact value-blind plan, creates a bearerless apply request after revalidation, or reads authenticated request status. Provisioning the machine-local seal key and creating a request both require `confirm` plus an out-of-band approval token; MCP never claims or applies the request.
- **Vault**: `phantom_list_secrets`, `phantom_status`, `phantom_init`, `phantom_add_secret_interactive`, `phantom_add_secret` (`generate: true` creates a local random secret; plaintext input is refused), `phantom_remove_secret`, `phantom_rotate`, `phantom_copy_secret`
- **Detection + diagnostics**: `phantom_doctor`, `phantom_why`, `phantom_check`, `phantom_env`, `phantom_validate_secret`, `phantom_validate_all`
- **Local-to-cloud**: `phantom_wrap`, `phantom_unwrap`, `phantom_sync`, `phantom_cloud_push`, `phantom_cloud_pull`, `phantom_cloud_status`
- **Teams**: `phantom_team_list`, `phantom_team_create`, `phantom_team_members`, `phantom_team_invite`, `phantom_team_key_publish`, `phantom_team_vault_push`, `phantom_team_vault_pull`
- **Advanced audit, rotation, expiry, and compliance**: `phantom_audit_recent`, `phantom_audit_stats`, `phantom_audit_analytics`, `phantom_audit_anomalies`, `phantom_audit_anomalies_realtime`, `phantom_audit_hotspot_alerts`, `phantom_audit_incidents`, `phantom_leak_incidents_realtime`, `phantom_audit_alerts`, `phantom_audit_export_report`, `phantom_compliance_status`, `phantom_rotate_with_candidate`, `phantom_rotate_promote`, `phantom_rotate_provider`, `phantom_rotate_with_expiry`, `phantom_list_with_expiry`, `phantom_secret_rotation_due`, `phantom_validation_schedule`, `phantom_validation_history`, `phantom_secrets_expiry_check`, `phantom_secrets_auto_rotate`, `phantom_expiry_enforce`, `phantom_rotation_schedule_next`, `phantom_apply_expiry_policy`

`phantom_secrets_auto_rotate` and `phantom_rotate_with_expiry` are deprecated
compatibility names for approved local `phm_` token remaps. They do not rotate
a provider credential, renew TTL/`rotated_at` metadata, clear leak incidents,
or sync credentials. `phantom_rotate_provider` is also hard-denied before
credential or network access in current releases. Team invites may assign only `member` or `admin`; ownership transfer
is not an invite role.

Tools that write state, retrieve or use credentials, or make provider/network
requests are disabled by default. They can reach their `confirm: true` and
one-use `approval_token` gates only when the operator sets
`PHANTOM_MCP_EFFECTS=trusted-terminal` in a server environment outside agent
authority. `phantom mcp-approve` requires attached stdin/stderr, shows the
bounded value-blind effect plus exact parameters, and requires a fresh typed
challenge before approval. A same-user shell or agent-controlled PTY can
defeat that ceremony; leave effects disabled unless the approval command and
`~/.phantom` approval storage are outside the requesting agent's authority.
Conditional tools keep
their inspection mode ungated and activate both gates only for the effectful
parameters. Real secret values are never accepted as MCP tool arguments;
provider-issued credentials are entered out-of-band in a trusted terminal.
For a new local random secret, `phantom_add_secret` with `generate: true`
requires the same approval gates and returns only `name` and `fingerprint`.
It refuses existing names and does not create a provider credential or a proxy
route. See [generated secrets](docs/generated-secrets.md) for delivery limits.
The exact 54-tool names,
descriptions, and JSON schemas are mirrored from runtime `tools/list` into
[`mcp-registry/server.json`](mcp-registry/server.json), and release smoke tests
reject any drift.

`phantom_rotate_with_candidate` and `phantom_rotate_promote` remain in the
54-tool compatibility catalog as deprecated hard denials. They never create,
validate, or promote a candidate and never change vault or shadow metadata;
`phantom_rotate_provider` is also hard-denied before credential or network
access in current releases. `phantom add` creates new names only and refuses existing-name
replacement before reading a value. Replacing a credential therefore requires
a separately reviewed provider rotation plus an explicit trusted-terminal
remove-and-add sequence; those are distinct, non-atomic operations.

Workspace setup is deliberately split across trust boundaries. MCP can call
`phantom_setup_workspace` with `phase=propose`, then `phase=request_apply` using
the exact returned `plan_id` and `pre_state_id`. The first proposal requires
dual approval only when it must provision the machine-local plan-seal key;
`request_apply` always requires dual approval because it persists a value-free
request outside the repository. Apply it from an attached trusted terminal
with `phantom workspace apply --request <ID>`; MCP has no claim or apply
operation.

One command per AI client; Phantom writes the right config file in the right place:

```bash
phantom setup --client claude     # project MCP; see docs/claude-code.md for v0.7.9 migration
phantom setup --client cursor     # ~/.cursor/mcp.json
phantom setup --client windsurf   # ~/.codeium/windsurf/mcp_config.json
phantom setup --client codex      # ~/.codex/config.toml
phantom setup --client gemini     # ~/.gemini/settings.json (Gemini CLI)
phantom setup --client claude --print   # snippet to stdout for any other client
```

Install both `v0.8.11` release binaries before setup. Version `0.8.11` records the
running `phantom` executable with `mcp serve` when it can resolve that executable,
otherwise it looks for a local standalone `phantom-mcp`. Setup has no network
package-runner fallback and fails closed when neither local runtime is
executable. Inspect the generated entry, then restart the AI tool so it picks up
the new config.

Phantom's stdio MCP server can be configured in MCP clients that support local
command servers. The setup writer currently has reviewed presets for Claude
Code, Cursor, Windsurf, Codex, and Gemini CLI; other clients require their own compatible
configuration.

## Cloud backup + Dashboard

Back up and restore a vault on the same keychain machine with client-side
encryption. Phantom Cloud receives the encrypted vault payload rather than the
decrypted secret values; endpoint, client, account, and OS-keychain security
remain part of the trust boundary. The cloud encryption key is generated and
stored in the local OS keychain. Phantom does not currently ship key transfer or
recovery, so account sign-in without that key cannot decrypt this backup.
Login, logout, cloud push/pull, and browser open are not headless agent actions:
run them with stdin, stdout, and stderr attached to a terminal outside the
requesting agent's authority and complete each fresh exact typed challenge.
The public hosted service is not currently commissioned for authenticated
cloud or dashboard use. The commands below document the source-backed flow for
a future verified deployment and entitled account; they are not a live-service
acceptance receipt.

```bash
$ phantom login
# Opens GitHub OAuth (device code flow)

$ phantom cloud push
# After commissioning: encrypted client-side and uploaded to the configured service

$ phantom cloud pull   # restore on the machine that holds the original cloud key
# Downloaded and decrypted locally

$ phantom open
# After commissioning: opens the configured read-only dashboard.
```

Cloud backup uses ChaCha20-Poly1305 with a random client-side passphrase stored
in the OS keychain and derived via Argon2id for encryption. The server stores
only ciphertext. Team vaults are separate: they wrap a shared vault key to each
registered member's X25519 public key; that does not make personal cloud backups
portable.

## Team vaults (source-backed pilot)

The repository includes fixed-membership team-vault workflows intended for a
planned hosted Pro pilot. Pilot eligibility, team and vault limits, and pricing
are TBD; no self-serve checkout is commissioned. The
service path stores ciphertext plus per-member encrypted key shares. Team roles
gate invitation management, but all members can read and write the shared vault;
member removal and atomic offboarding rotation are not shipped. Treat this as a
pilot capability until the hosted service and account entitlement are commissioned.
CLI team mutations require the same attached trusted-terminal ceremony before
credential, keypair, vault-value, or network access. MCP team reads and writes
are provider requests and remain disabled by default behind `confirm` plus a
one-use out-of-band approval token.

```bash
$ phantom team create "engineering"
# Creates a team; you become the owner.

$ phantom team invite <team_id> <github-username>
# Invites by GitHub login.

$ phantom team key-publish <team_id>
# Registers your X25519 public key on the team.
# (Run once per team; the private key stays in the OS keychain.)

$ phantom team vault-push <team_id>
# Encrypts the current project's vault with a fresh symmetric key,
# wraps that key (X25519 + ChaCha20-Poly1305) for every member that
# has a registered public key, then uploads.

$ phantom team vault-pull <team_id>   # on a teammate's machine
# Pulls, decrypts the per-member share with their private key,
# decrypts the vault, writes secrets locally.
```

### Experimental: X-Wing hybrid team share

The `pq-hybrid` cargo feature of the `phantom-secrets-core` crate adds an
experimental X-Wing (X25519 + ML-KEM-768) team key share. It is off by default and does not change default behavior: the
default build keeps the X25519 share described above. The X-Wing share is local
only. phm.dev does not accept it yet, because the hosted team key route takes
32-byte public keys and an X-Wing public key is 1216 bytes. The `x-wing` and
`ml-kem` crates are unaudited, and X-Wing is pre-1.0. Do not rely on it for
production secrets.

### Proxy upstream TLS key exchange

The proxy's HTTPS client uses the aws-lc-rs provider and offers the hybrid
X25519MLKEM768 group first, then X25519, secp256r1 and secp384r1. A hybrid key
exchange is used only if the upstream server supports it. A hermetic test confirms that a local
server accepting only X25519MLKEM768 negotiates it with the proxy, and that a
server sharing no group with the proxy fails the handshake. Which group a given
provider negotiates is not tested. To see the groups this build offers, read
from the proxy's own TLS config:

```bash
phantom doctor --pq
```

After a hosted deployment is commissioned and accepted, its read-only team
dashboard is designed to show team memberships and member lists.

## Command Reference

Global flags work on every command: `-v`/`--verbose` enables debug logging, `--debug` also prints each error's numbered causes and a stack backtrace (the default `Error:` / `Caused by:` output stays short), `-q`/`--quiet` suppresses progress from `exec`, `wrap` and `unwrap`, and `--json` selects machine-readable output where a command supports it. After a `--`, flags belong to the wrapped command.

| Command | Description |
|---------|-------------|
| `phantom init` | Import `.env` secrets into vault and rewrite with phantom tokens. `--from PATH` / `-f PATH` reads a different dotenv file (default `.env`; `.env.local` and `.env.development` are auto-detected). Use `--empty` to initialize a new project before its first `phantom add`; `add` does not auto-create project state. `--all <DIR>` processes eligible repositories found by the bounded five-level scan; discovery stops below the first matching repository. `--dry-run` reports the keys and files init would write without changing anything (with `--all`, the exact repository set); `--jobs N` / `-j N` controls `--all` parallelism. An existing `.env.example` is left unchanged. |
| `phantom exec -- <cmd>` | Start an authenticated proxy and run a command with secret injection. `--bind-source <CHECKOUT>` opts a linked git worktree into its source checkout's custody namespace; it is accepted only when both share a git common dir and a byte-identical `.phantom.toml` |
| `phantom exec --scrub-output -- <cmd>` | Also scrub child stdout/stderr for active managed values and recognized credential formats |
| `NAME=secret://NAME phantom exec --refs-only -- <cmd>` | Serve only the referenced names: other dotenv names get no session token, no base-URL override and no proxy route |
| `phantom start` | Run an explicitly supervised foreground proxy; keep its trusted terminal open and press Ctrl-C there to stop |
| `phantom start --daemon` / `phantom stop` | Detached start fails closed; stop is a TTY-only legacy-state diagnostic that never kills or deletes, not current process control |
| `phantom list` | Show secret names stored in vault (never values; `--json` for machine-readable output; `--scope dev`, `--scope staging`, or `--scope prod` to filter an exact environment; `--show-expiry` adds each TTL countdown; `--min-anomaly-score N` keeps secrets at or above an audit-log anomaly score of 0, 1, or 2, and an unreadable or tampered log is an error) |
| `phantom add <KEY>` | Create a new secret name transactionally in an initialized project through a hidden terminal prompt or trusted `--stdin` producer (64 KiB cap; input with more than one line needs `--multiline` to keep every line or `--first-line` to keep only the first), or locally generate a 256-bit random value with `--generate` (prints only a value-free name/fingerprint receipt); `--dry-run` reports the key and files the add would write without reading a value; existing names are denied before any value read and are never replaced |
| `phantom remove <KEY>` | After exact trusted-terminal confirmation, transactionally remove the vault value, lifecycle config, and exact managed-dotenv mapping; headless use fails before value access or mutation. `--dry-run` reports the key and files the removal would write without deleting anything |
| `phantom reveal <KEY>` | From an attached trusted terminal, review and type the exact challenge before printing one value or copying it (`--clipboard` / `-c`) for an auto-cleared 30-second clipboard window |
| `phantom git-credential get`, `phantom git-credential store`, `phantom git-credential erase` | Supply the selected project vault credential (`--secret NAME`, default `GITHUB_TOKEN`) only to a pipe for HTTPS github.com; terminals and files are refused. See [GitHub credential helper](docs/git-credential.md) for setup and the plaintext handoff boundary. |
| `phantom status` | Show vault/mapping state and whether the machine-local lifecycle lock is held; a held lock does not authenticate or identify a listener. `--json` emits the value-free [status contract](docs/hub-status-contract.md); `--oneline` prints a compact line for shell prompts |
| `phantom rotate` | After an exact attached-terminal challenge bound to the project, config, managed dotenv, and sorted protected-name digest, regenerate every local phantom token (old mappings become invalid). Headless use fails before vault access or mutation. Provider-backed `--name`/`--provider` execution is hard-denied before credential or network access in current releases; `--batch` (with `--rotation-window-days N`, default 30) gives metadata-only guidance, and `--sync` is rejected for a local token remap. |
| `phantom grant add <provider>` | Reserved provider-enrollment surface; hard-denied before credential or network access in current releases. See [Provider grants](#provider-grants). |
| `phantom grant list` / `phantom grant status` | Read provider-grant names, providers, lifecycle state, and expiry metadata without returning credential values. |
| `phantom grant revoke <provider>` | Reserved remote-revocation surface; currently fails closed before local mutation because provider revocation is not wired. |
| `phantom doctor` | Check configuration and vault health (`--fix` to auto-repair safe issues, `--expiry` to also warn about expired or soon-to-expire secrets). Reports install source, vault backend, audit-log status, Argon2 params, and MCP wiring per client. `--json` emits one report on stdout; `--strict` exits 2 when the report has any issue, warnings included; `--output PATH` writes the full report to a new file (never overwritten) and prints a one-line summary. `--pq` prints a read-only post-quantum readiness report instead, and `--all` prints one read-only report combining the health checks, the post-quantum report, agent readiness, MCP approval status, and the gateway base-URL environment |
| `phantom agent report` | Emit a read-only AI-agent readiness report (`--json` for automation). Reports `unsafe`, `protected`, `verified`, `team-ready`, or `compliance-ready` |
| `phantom agent doctor` | Human-readable agent readiness view backed by the same policy engine; `--json` emits the value-free [preflight contract](docs/agent-preflight-contract.md) (`--vault` to probe the vault, `--strict` for verdict exit codes) |
| `phantom agent status` | Read-only, value-free view of MCP approval state (`--json`) |
| `phantom agent setup` | Preview or apply safe defaults for agent use (`--dry-run` first, `--apply` to write changes). `--json` is accepted only to refuse with an explicit error; run it without `--json` |
| `phantom workspace plan [--json]` | Build an exact sealed setup plan and create a value-free pending request; does not change the workspace or vault |
| `phantom workspace apply --request <ID>` | Recompute and claim the exact request in an attached trusted terminal, require typed confirmation, then apply transactionally with rollback on failure |
| `phantom workspace status --request <ID> [--json]` | Read authenticated, value-free request state |
| `phantom vault doctor` | Count Phantom keychain items by metadata only (no values, no prompts): live, orphaned and unmapped namespaces, and secret names duplicated across projects. See docs/vault-hygiene.md |
| `phantom vault gc` | Delete orphaned Phantom keychain items by service and account. Dry run unless `--apply`; `--include-superseded` also retires older copies of live checkouts that the shared namespace covers; `--manifest` records each delete's outcome and service name, never values |
| `phantom vault migrate-linux` | From an attached trusted terminal on a headed Linux desktop, copy and exactly verify this project's keyutils credentials in Secret Service, retain the source entries, and publish the private backend marker last |
| `phantom check` | Scan for unprotected secrets (pre-commit hook, `--staged`, `--runtime`, `--log PATH`) |
| `phantom redact --stream` | Scrub known credential shapes from stdin to stdout, flushing each line; no vault access. Rejects lines over 1 MiB; shape detection cannot cover arbitrary or encoded secrets. |
| `phantom sync` | Push secrets to Vercel / Railway (`--platform vercel\|railway` / `-p` picks one target, otherwise every configured target; `--project ID` overrides the project; `--dry-run --json` previews safely; `--only PATTERN` filters by glob, repeatable). A live sync requires an attached trusted terminal and an exact typed challenge. |
| `phantom pull` | Pull secrets from Vercel / Railway into vault (`--from vercel\|railway`, `--project ID`; Railway also takes `--environment`, default `production`, and `--service ID`; `--force` overwrites existing local secrets). Pull requires an attached trusted terminal and an exact typed challenge. |
| `phantom setup` | Wire Phantom into an AI client. `--client claude` (default), `cursor`, `windsurf`, `codex`, or `gemini`. `--print` emits a snippet; `--status` reports client wiring without writes (`--json` for automation). `--dry-run` previews Cursor, Windsurf, Codex, or Gemini changes. `--replace` replaces a differing entry with a backup and manifest; `--undo` previews restoration, and `--undo --apply` applies it; add `--force-undo` to also undo files that changed after setup wrote them. `--audit-mode none\|local` configures audit encryption (`cloud-signed` is reserved and refused). |
| `phantom mcp serve` | Run the MCP stdio server in-process; this is the entry `phantom setup` writes into AI-client configs |
| `phantom mcp-approve <NONCE>` | From an attached trusted terminal, review the bounded value-blind effect and exact parameters for a pending MCP nonce, type its fresh challenge, and receive the one-use `approval_token` |
| `phantom env` | Generate `.env.example` for team onboarding (`--output FILE` / `-o FILE` picks another name) |
| `phantom export` | From an attached trusted terminal, review an exact value-blind plan, type its fresh challenge, and enter a dedicated passphrase through the hidden prompt. `--output PATH` / `-o PATH` names the new encrypted backup, which must not already exist. Export `--passphrase-file`, plaintext export, argv passphrases, existing targets, symlinks, and paths outside the project fail closed. |
| `phantom import` | From an attached trusted terminal, review and type the exact source/target/name/overwrite challenge before restoring a backup or importing Doppler, Infisical, dotenvx, 1Password, or env data (`--from doppler\|infisical\|dotenvx\|1password\|env` with `--file PATH`). `--force` selects the reviewed overwrite set but never bypasses consent. A bounded private passphrase file (`--passphrase-file FILE`, at most 4096 bytes) is accepted only on non-Windows platforms and still requires the terminal ceremony. |
| `phantom audit show` | Print recent audit events from the newest 8 MiB of the log (`--last N`, `--op OP`, `--name NAME`, `--leaked-secrets` for response-leak events only, `--json`, `--output PATH` to write a new file and print a one-line summary); says when older events were not examined or lines were skipped. Requires `PHANTOM_AUDIT=1` |
| `phantom audit tail` | Follow the audit log live (`--op`, `--name` filters) |
| `phantom audit path` | Print the absolute path to the audit log file |
| `phantom audit verify` | Verify HMAC-SHA256 chain integrity; exits 1 on verification failure. `--json` includes failure guidance; `--with-context` displays decrypted context and cannot be combined with JSON. |
| `phantom audit hotspots` | Read-only access-spike alerts (`--name NAME`, `--include-acked`, `--json`); acknowledgement and snoozing use the gated MCP tool. |
| `phantom audit incidents` | Read-only leak incidents correlated from `proxy.response_leak` events (`--min-confidence`, `--json`). Confidence of 0.95 or more means rotate at the provider and store the replacement from a trusted terminal. |
| `phantom audit alerts` | Show persisted leak-incident alert records (`--last N`, `--json`; `--backfill` re-runs correlation first) |
| `phantom audit stats` | Per-secret access counts and timing (`--json`, `--top N`, `--analytics`, `--min-anomaly-score`) |
| `phantom audit anomalies` | Anomaly alerts from the audit log (`--realtime` to follow, `--threshold`, `--name`, `--max-accesses-per-hour`, `--max-quiet-days`, `--json`) |
| `phantom audit analytics` | Export audit analytics for external dashboards (`--window DAYS`, `--format json\|csv`, `--min-anomaly-score 0.0-1.0`, `--export FILE` creates a new file, `--auto-alert-on-anomaly` exits nonzero as a CI gate) |
| `phantom audit export` | Export timestamped access records for compliance (`--format csv\|json`, `--period 7d\|30d\|all`, `--min-anomaly-score 0.0-1.0`) |
| `phantom audit export-range` | Export raw audit rows by date range, secret, operation or PID (`--from`, `--to`, `--name`, `--op`, `--pid`, `--format`) |
| `phantom audit report` | Build a compliance report (`--type compliance`, the only and default type; `--from`, `--to`, `--compact`; `--save` also writes it to `~/.phantom/reports/`) |
| `phantom audit feed` | Project audit NDJSON from stdin into value-free workbench events; `--follow PATH` tails a file, and `--cursor CURSOR` resumes after a cursor it emitted. See [audit feed](docs/audit-feed.md). |
| `phantom leaks plan` | Read-only dry run of what leak response would do for active incidents (`--min-confidence`, `--json`). Writes nothing, makes no network calls, prints names only. Reads the optional `[leak_response]` policy (`on_leak = "off" | "plan" | "revoke"`, default `plan`; `revoke` needs `allow_revoke = true` and still only plans because live revoke is disabled in shipped builds) |
| `phantom login` | From an attached trusted terminal, approve an exact network plan, then separately approve browser opening/polling and keychain persistence |
| `phantom logout` | From an attached trusted terminal, approve deletion of persistent cloud authorization from the OS keychain |
| `phantom cloud push` | After exact trusted-terminal confirmation, push a client-encrypted vault. Refused before the prompt when a secret is overdue under enforced rotation, demoted to read-only, or has unreadable lifecycle metadata. A remote success followed by local reconciliation failure is partial success and must not be retried automatically. |
| `phantom cloud pull` | After exact trusted-terminal confirmation, pull and decrypt a vault. `--force` declares overwrites and never bypasses the ceremony. Without it, skipped existing entries preserve the prior merge base and block later push until a fully reconciled approved pull. |
| `phantom cloud status` | Authenticated provider read; requires attached trusted terminals and an exact challenge before stored-bearer or network access |
| `phantom wrap` | Wrap selected package.json scripts with `phantom exec`; `--only A,B` selects names and `--skip X,Y` excludes them. Scripts still need a supported API route, and shell command lines are left unchanged. See [script wrapping](docs/exec.md#packagejson-scripts). |
| `phantom unwrap` | Restore original package.json scripts |
| `phantom watch` | Watch managed dotenv files and report new unprotected secrets. `--auto` hard-denies before mutation in current releases; use transactional `phantom init`. |
| `phantom why <KEY>` | Explain why a key is or is not protected and how `phantom exec` delivers it (`no_route` means no built-in proxy route injects it). Works before init; `--json` prints the same shape as MCP `phantom_why`; `--strict` exits 2 when the key is not protected |
| `phantom copy <KEY> --to <DIR>` | Copy a secret to the initialized target project `DIR` after exact trusted-terminal confirmation (`--rename NAME` stores it under a new name); refuses existing target vault, config, or managed-dotenv ownership rather than overwriting. If both projects set `owner` in `.phantom.toml` (`personal`, `company[:name]`, `client:name`) and they differ, the copy is refused unless `--allow-cross-owner` is passed |
| `phantom team list` / `phantom team members` | Authenticated, value-blind provider reads. CLI requires attached trusted terminals and an exact challenge before bearer/network access; MCP requires `confirm` plus out-of-band approval. |
| `phantom team create`, `phantom team key-publish`, `phantom team vault-push`, `phantom team vault-pull`, `phantom team rotate-vault` | Run CLI team effects only from an attached trusted terminal and complete the exact challenge before credential, keypair, vault-value, or network access. |
| `phantom team invite` | Invite only `member` (default) or `admin` through `--role`; requires an attached trusted terminal and the exact challenge before bearer or network access. |
| `phantom validate` / `--watch` | Send selected credentials (`--check-all` for every secret; `--jobs N` / `-j N` concurrent jobs, default 4) to configured validators only after exact trusted-terminal consent; watch authorization ends when config or the vault name set changes |
| `phantom validate schedule` | Read status without mutation (`--status`); setting or disabling (`--disable`) persistent scheduler policy requires attached terminals and an exact typed challenge |
| `phantom validate history` | Show past validation runs (`--last N`, default 20) |
| `phantom expiry set` | Persist lifecycle policy only after attached-terminal confirmation |
| `phantom expiry enforce` | Read-only expiry check; `--fail-closed` also fails a secret with no expiry policy |
| `phantom expiry rotate` | Deprecated local token remap; provider credentials and expiry metadata stay unchanged |
| `phantom secrets-expiring-soon` | List expired or expiring secrets (`--days N`, default 7; `--json`). `--auto-rotate` is a deprecated local `phm_` token remap only; provider credentials and expiry metadata stay unchanged, and `--sync` is rejected |
| `phantom fleet-status` | Read-only, value-free fleet posture: every secret's name, expiry state, last stored validation result, and rotation-schedule state, plus the names with overdue rotations. `--json` emits the documented [fleet-status schema](docs/fleet-status.md); `--expiring-within DAYS` (default 7) sets the `expiring_soon` window; `--strict` exits 2 when anything needs attention or the inventory is partial |
| `phantom open [page]` | From an attached trusted terminal, open only the reviewed aliases `dashboard`, `billing`, `team` (or `teams`), `docs`, `pricing`, `github` (or `repo`), `issues`, or `site` (or `home`); arbitrary URLs, paths, and unknown aliases are rejected |
| `phantom upgrade` | `--check-only` performs a read-only version lookup only for an eligible standalone install. Live standalone replacement requires attached terminals and two exact challenges; managed installs route to their owner, ambiguous installs fail closed, and `--force` is rejected. |
| `phantom completion <shell>` | Print a shell-completion script (bash, zsh, fish, powershell, elvish) |
| `phantom crypto inventory` | List the algorithms and format tags Phantom uses, with role, status and quantum class (`--format text` or `json`). Reads no vault, key, or config; not a CycloneDX CBOM |

`phantom list --scope ENV` is read-only and keeps qualified names in its output.
Omitting `--scope` lists all environments. `--scope default` includes both
legacy bare names and `default/` names. An unknown valid scope returns an empty
list; the active `.phantom/env` selector is never changed.

## Machine output

Use `--json` for scripts: `phantom env --json`, `phantom audit path --json`,
and `phantom add NAME --generate --json` print one JSON object on stdout.
Their `schema` fields are `env.v1`, `audit.path.v1`, and `add.v1`.
They report names and metadata, never secret values or persistent mappings.
`env.v1` and `add.v1` also include `durability_verified` (bool) and `warnings`
(array of strings). When a verified write cannot prove directory crash
durability, `durability_verified` is false and `warnings` holds that warning.
Those two JSON commands then leave stderr empty, because the receipt carries
the signal. `audit.path.v1` has no durability field, so its stderr warning
stays.
Command failures print `{"schema":"error.v1","code":"command_failed","message":"..."}`
on stderr and exit nonzero. Without `--json`, output stays the same.
Other commands keep their existing JSON support and formats.

### Exit codes

Scripts and agents can branch on the process exit status. `phantom --help`
prints the same table.

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The command failed: a finding was reported, or an unexpected error |
| 2 | Bad usage (unknown command, flag, or value), or a `--strict` report found issues |
| 3 | Not found: no such secret, key, or `.phantom.toml` |
| 4 | Refused by policy before any change (trusted-terminal ceremony, positional secret value, cross-owner copy without `--allow-cross-owner`) |
| 5 | A needed local service is unavailable (locked vault, proxy could not start, clipboard refused) |
| 141 | The reader of stdout went away (`phantom list \| head`) |

Codes 1 and 2 are the statuses the CLI always used. Codes 3 to 5 are defined
and carried through any error chain, but commands adopt them one at a time, so
treat a nonzero status you do not recognize as a generic failure. `phantom exec`
passes the wrapped command's own exit status through unchanged.

## Scrubbing run logs

Pipe both output streams through the redactor before saving or forwarding logs:

```bash
set -o pipefail
your-command 2>&1 | phantom redact --stream > run.log
```

Known provider tokens become `[REDACTED]`. Each complete line is flushed
immediately; a partial line waits for its newline or EOF so tokens split across
pipe writes remain protected. Non-UTF-8 bytes and line endings are preserved.
An input error or a line exceeding 1 MiB stops the stream with a nonzero exit
without forwarding that line. This detects token shapes, not arbitrary secrets,
encoded credentials, or multiline private keys. It does not rotate leaked keys.

## Rotating real provider credentials

Current Phantom releases do **not** execute live provider issuance or rotation. Every
provider path, single-provider CLI, batch CLI, MCP, grant enrollment, additive
issuance, and destructive/rolling refresh, is hard-denied before provider
credential access and before network I/O. Operators must rotate at the vendor,
then use Phantom's trusted local secret-entry path. Source adapters and exact
`cfg(test)` mocks are transaction-design evidence, not provider activation,
commissioning, or acceptance.

### Provider support matrix

| Provider | Support | Notes |
|----------|---------|-------|
| `vercel` | Hard denied | Additive issuance can orphan a live successor after a local failure; no provider call in current releases |
| `google` | Hard denied | Secret Manager version creation remains disabled pending durable successor recovery and verified abort |
| `github` | Hard denied | GitHub App installation-token issuance remains disabled pending the same recovery contract |
| `stripe` | Hard denied | Raw keys are manual; rolling OAuth refresh can invalidate the predecessor before successor recovery |
| `aws` | Hard denied | SigV4 access-key-pair rotation is not implemented |
| `sentry` | Hard denied | Installation-token issuance remains disabled pending durable successor recovery |
| `supabase` | Hard denied | PAT rotation is manual; OAuth/additive issuance paths are not commissioned |

`phantom rotate --batch` remains metadata-only discovery/manual guidance and
fails closed before vendor execution. No single-provider exception exists.

## Features

- **Encrypted vault** -- macOS Keychain, Linux keyutils by default, or Windows Credential Manager, with a ChaCha20-Poly1305 encrypted-file fallback for CI and headless environments. Linux keyutils entries do not survive a reboot; a headed Linux project can run `phantom vault migrate-linux` from a trusted terminal to copy and verify its vault in persistent Secret Service before switching. Phantom does not claim Secure Enclave hardware binding. Argon2id uses m=64 MiB, t=3, p=1.
- **Phantom tokens** -- 256-bit CSPRNG `phm_` placeholders in `.env`, rotatable on demand
- **Authenticated proxy sessions** -- each proxy run generates a fresh `PHANTOM_PROXY_TOKEN`; CLI-generated SDK URLs include it for compatibility, and header-aware clients can opt into `x-phantom-proxy-token` with `PHANTOM_PROXY_HEADER_AUTH_ONLY=1`
- **Route-owned credential injection** -- Client headers and bodies never resolve `phm_` tokens. After authenticating and matching an exact built-in route, the proxy injects that route's configured vault secret only into its fixed authentication header; a missing mapping fails before any upstream call. Request bodies are still collected under a hard byte cap before forwarding. Custom routes: `phantom exec` and `phantom start` both refuse a custom route in `.phantom.toml` before vault access and run only Phantom's exact built-in routes; `phantom doctor` names the service that blocks launch. The reason: anything in the repository, `.phantom.toml` included, may have been written by an agent or by an untrusted change, and the file has no integrity protection, so a custom route would be a self-issued exfiltration channel. Approving a custom route is not supported yet (see [SECURITY.md](SECURITY.md)).
- **Full SSE/streaming support** -- Response streaming preserved end-to-end for OpenAI, Anthropic, and other streaming APIs
- **Smart detection** -- Heuristic engine distinguishes secrets (`*_KEY`, `*_TOKEN`, `sk-*`, `ghp_*`) from config (`NODE_ENV`, `PORT`)
- **Platform sync** -- Push/pull secrets to Vercel and Railway
- **Pre-commit hook** -- Runs `phantom check --staged` when Git invokes the hook; it checks staged dotenv content plus a bounded set of hardcoded-key prefixes. Hooks can be bypassed or skipped, so CI and a broader secret scanner remain necessary.
- **MCP server** -- value-blind vault, diagnostics, cloud, team, audit, rotation, validation, expiry, and compliance responses for Claude Code, Cursor, Windsurf, Codex, and Gemini CLI; effectful compatibility tools remain separately gated and disabled by default
- **Cloud backup** -- client-encrypted same-keychain-machine backup and restore; key transfer and recovery are not shipped, and deployed-service and account configuration remain separate operational gates
- **Export/import** -- Encrypted export requires an attached terminal, exact challenge, and hidden passphrase; export passphrase files, plaintext, and argv passphrases are disabled. Import uses its own exact terminal ceremony; only non-Windows encrypted-backup import may read a bounded private passphrase file. Competitor imports support Doppler, Infisical, dotenvx, 1Password, and plain `.env`.
- **Tamper-evident audit log** -- `PHANTOM_AUDIT=1` writes vault events as JSONL to `~/.phantom/audit.log`. Each entry is chained with HMAC-SHA256; `phantom audit verify` detects tampering. `phantom audit show`, `tail`, `path`, `hotspots`, `incidents`, `alerts`, `stats`, `anomalies`, `analytics`, `export`, `export-range`, `report` and `feed` provide log, alert and export access (see the [Command Reference](#command-reference)).
- **Response scrubbing** -- Scrubs configured secret values from supported API response paths before returning data to the caller
- **Script wrapping** -- `phantom wrap` wraps selected runtime/build scripts (`dev`, `start`, `serve`, `build`, `deploy`; anything else, such as `preview`, only with `--only`) and deliberately leaves test, lint, type, and format scripts alone, with the same selection in the CLI and the MCP `phantom_wrap` tool; a script that is a shell command line (`VAR=value cmd`, `a && b`, pipes) is left unchanged and reported, because `phantom exec` runs one program without a shell
- **Watch mode** -- `phantom watch` reports new unprotected secrets; legacy `--auto` hard-denies before mutation, so protection stays a reviewed transactional `phantom init`
- **Multi-project scanner** -- `phantom init --all <DIR>` processes eligible repositories found within a five-level bounded scan and stops below the first matching repository; use `--dry-run` to verify the exact set and `--jobs N` to control parallelism
- **Multi-IDE setup** -- `phantom setup --client claude|cursor|windsurf|codex|gemini` writes the right MCP config for each AI tool, or `--print` for a generic snippet
- **Agent readiness** -- `phantom agent doctor` and `phantom agent report --json` report bounded protection findings and activation gaps; they do not certify a repository or agent as safe
- **Enriched diagnostics** -- `phantom doctor` reports install source, vault backend, audit-log status, Argon2 params, and MCP wiring per client
- **Secret explainer** -- `phantom why <KEY>` explains detection heuristics
- **Cross-project copy** -- `phantom copy` shares secrets between project vaults
- **Team vaults** -- Fixed-membership encrypted sharing; owner/admin roles gate invitations, while current vault access is member-wide and offboarding rotation is not shipped
- **Fail-closed service routing** -- agentic proxy sessions accept Phantom's exact built-in OpenAI, Anthropic, Stripe, Supabase, and other reviewed routes; repository-defined destinations are rejected pending trusted-terminal approval support
- **Threat model** -- See [THREAT_MODEL.md](THREAT_MODEL.md) for assets, actors, mitigations, and known gaps

## Installation

### Homebrew (macOS)

Homebrew 6 requires explicit formula trust for third-party taps:

```bash
$ brew tap ashlrai/phantom
$ brew trust --formula ashlrai/phantom/phantom
$ brew install ashlrai/phantom/phantom
```

As of 2026-12-18, the public
[`ashlrai/homebrew-phantom`](https://github.com/ashlrai/homebrew-phantom) tap
installs both `phantom` and `phantom-mcp` from the
[`v0.8.24` GitHub release](https://github.com/ashlrai/phantom-secrets/releases/tag/v0.8.24).
The tap previously served `v0.7.9` (bumped from `v0.7.8` in ashlrai/homebrew-phantom#7). A `v0.7.8` Homebrew install wrote
Claude Code MCP registration to the legacy location; see the
[Claude Code guide](docs/claude-code.md) for the manual `.mcp.json` step.
This repository's formula mirror now points at the verified `v0.8.11` archives
below, which you can also install directly.

<a id="exact-v087-github-assets"></a>
<a id="exact-v0811-github-assets"></a>
### Exact v0.8.11 GitHub assets

Use the asset matching your OS and architecture. Download its adjacent
`.sha256` file from the release, verify it before extraction, and place both
`phantom` and `phantom-mcp` (`.exe` on Windows) on `PATH`.

<!-- fresh:begin readme-release-asset-table -->
| Platform | `v0.8.11` archive | Published checksum |
|---|---|---|
| macOS Apple Silicon | [`phantom-aarch64-apple-darwin.tar.gz`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-aarch64-apple-darwin.tar.gz) | [`sha256`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-aarch64-apple-darwin.tar.gz.sha256) |
| macOS Intel | [`phantom-x86_64-apple-darwin.tar.gz`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-x86_64-apple-darwin.tar.gz) | [`sha256`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-x86_64-apple-darwin.tar.gz.sha256) |
| Linux x86_64 | [`phantom-x86_64-unknown-linux-gnu.tar.gz`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-x86_64-unknown-linux-gnu.tar.gz) | [`sha256`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-x86_64-unknown-linux-gnu.tar.gz.sha256) |
| Linux ARM64 | [`phantom-aarch64-unknown-linux-gnu.tar.gz`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-aarch64-unknown-linux-gnu.tar.gz) | [`sha256`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-aarch64-unknown-linux-gnu.tar.gz.sha256) |
| Windows x64 | [`phantom-x86_64-pc-windows-msvc.zip`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-x86_64-pc-windows-msvc.zip) | [`sha256`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-x86_64-pc-windows-msvc.zip.sha256) |
| Windows ARM64 | [`phantom-aarch64-pc-windows-msvc.zip`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-aarch64-pc-windows-msvc.zip) | [`sha256`](https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-aarch64-pc-windows-msvc.zip.sha256) |
<!-- fresh:end -->

On Linux, verify with `sha256sum -c <archive>.sha256`. On Windows, compare
`Get-FileHash -Algorithm SHA256 <archive>` with the published sidecar.

Linux x86_64, as one shell script:

```bash
archive=phantom-x86_64-unknown-linux-gnu.tar.gz
base=https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11
curl -fsSL -o "$archive" "$base/$archive"
curl -fsSL -o "$archive.sha256" "$base/$archive.sha256"
sha256sum -c "$archive.sha256"
tar -xzf "$archive"
mkdir -p "$HOME/.local/bin"
install -m 0755 phantom phantom-mcp "$HOME/.local/bin/"
export PATH="$HOME/.local/bin:$PATH"
phantom --version
phantom-mcp --version
```

Use the ARM64 archive name from the table on ARM64 Linux. The same steps
timed on a measurement VM are recorded in
[docs/FIRST-RUN.md](docs/FIRST-RUN.md).

### Build the exact release source

The `v0.8.11` tag resolves to source commit
`2c93e578d8d1a8097b32c1cd89292e339681b77c`:

```bash
$ git clone https://github.com/ashlrai/phantom-secrets.git
$ cd phantom-secrets
$ git checkout 2c93e578d8d1a8097b32c1cd89292e339681b77c
$ cargo build --release --locked --bin phantom --bin phantom-mcp
```

See [distribution status](docs/distribution-status.md) for dated npm, Homebrew, crates.io, and MCP Registry evidence. Prefer the checksum-verified `v0.8.11` GitHub assets for an exact install.

### Release-state snapshot

> [!IMPORTANT]
> **Release-state snapshot (verified 2026-11-16):** the current release is the
> immutable `v0.8.11` GitHub release at source commit
> `2c93e578d8d1a8097b32c1cd89292e339681b77c`. Its 19-asset release set,
> checksums, archive-specific SPDX SBOMs, GitHub provenance and SBOM
> attestations, and all six native release rows are bound to that immutable
> release record by tag-bound workflow
> [43947823026](https://github.com/ashlrai/phantom-secrets/actions/runs/43947823026).
> See [distribution status](docs/distribution-status.md) for the separately dated
> package-channel snapshot and its verification limits. The GitHub receipt alone
> does not prove npm, Homebrew, crates.io, MCP Registry, or hosted-service
> commissioning, provider activation, signing/notarization, certification, or
> customer acceptance. See
> [release readiness](docs/release-readiness.md) and
> [platform support](docs/platform-support.md).

### Connect an MCP client

```bash
$ phantom setup --client claude   # or cursor, windsurf, codex, gemini
```

## Architecture

The Rust workspace is organized as product crates plus fail-closed execution-kernel foundations. Presence in the workspace does not mean a foundation is activated in production.

| Layer | Crate | Role and current status |
|-------|-------|-------------------------|
| Product | `phantom-core` | Config, dotenv parsing/rewriting, tokens, auth, cloud client, audit, validation, and shared policy. |
| Product | `phantom-vault` | `VaultBackend` trait, OS keychain and encrypted-file backends, and shared cryptography. |
| Product | `phantom-proxy` | Authenticated loopback reverse proxy with fixed route-owned auth-header injection, inert client tokens, response scrubbing, and streaming support. |
| Product | `phantom-cli` | Operator CLI for initialization, proxy lifecycle, readiness, audit, import/export, sync, team, and workspace workflows. |
| Product | `phantom-mcp` | Stdio MCP server. The governed conversation facade is narrow; the advanced compatibility catalog uses separate legacy gates. |
| Product | `phantom-core/src/issuance`, CLI `grant` | Provider protocol/design foundations and value-free grant metadata. All live provider issuance/enrollment execution is hard-denied before credential or network access in current releases. |
| Local effect layer | `phantom-core::fs`, `phantom-vault` transactions | Retained project/config directory capabilities, exact identity/content/permission before-images, no-follow targets, single-link checks, and typed durable, committed-verified-with-durability-warning, or `CommittedButUncertain` (**Partial**) effects. |
| Setup kernel | `phantom-workspace` | Value-blind discovery, sealed planning, and recoverable trusted-terminal setup transactions. Non-Unix durable mutation fails closed. |
| Inactive foundation | `phantom-authority` | Closed authority contracts and deny-all production verification boundary. No live Locus verifier. |
| Inactive foundation | `phantom-locus-contract` | Value-free compatibility contract describing requirements for a future Phantom/Locus integration. |
| Inactive foundation | `phantom-broker` | Bounded broker protocol and durable replay/accounting primitives. No active transport, lease issuer, or runtime connection. |
| Inactive foundation | `phantom-runtime` | Closed engineering action schemas with a deny-all production executor. |

Project-local effects resolve from the retained root acquired with the project
transaction lock; global editor configuration is separately bounded beneath a
retained user-config authority. A renamed ambient path and replacement decoy do
not redirect those in-progress governed writes. These controls are not a
same-user sandbox: local locks coordinate Phantom writers, and another process
with equivalent user authority remains inside the threat model. See the
[architecture](docs/architecture.md), [threat model](THREAT_MODEL.md), and
[platform evidence matrix](docs/platform-support.md).

Initialization retains the reviewed project-root identity and exact
dotenv/config leaf snapshots before vault provisioning, then revalidates root
and leaf identity, bytes, and permissions under the project lock before
mutation. On Windows, new private anchored files/directories establish a
protected current-user DACL before content bytes, while replacements preserve
the reviewed exact DACL and inheritance state before writing. Those Windows
properties are source contracts; protected native Windows CI acceptance remains
pending.

`CommittedVerifiedButDurabilityUncertain` is committed, exactly verified
success with a value-free warning/receipt and must not be rolled back or
retried. `CommittedButUncertain` is the distinct **Partial** case requiring
operator reconciliation because verification or durability remains unresolved.

Vault-backed mutations resolve machine-local vault/application authority before
the project transaction lock, then compare the acquired root identity and
reread the exact config through that lock. This avoids the shared
process-environment/project-lock inversion without trusting project bytes during
the gap.

Phantom also tracks a pinned [Rama-derived engineering
standard](docs/rama-design-standard.md) for explicit network stacks, modular
crates, runnable examples, and tiered platform CI. Rama is a benchmark, not a
dependency, and the comparison is not a feature or platform-parity claim.

**Generated docs**: [`.devin/wiki.json`](.devin/wiki.json) steers [DeepWiki](https://deepwiki.com/ashlrai/phantom-secrets) page structure and diagrams; see [DeepWiki configuration](docs/deepwiki.md). It is generated orientation, not authoritative; [docs/architecture.md](docs/architecture.md) and the source are.

**`apps/web`** contains the Next.js site and backend routes for cloud vault sync, GitHub device authentication, and Stripe billing. The repository source and local tests are separate evidence from the currently deployed state at [phm.dev](https://phm.dev).

**Registry tracks**: See [distribution status](docs/distribution-status.md) for dated npm, Homebrew, crates.io, and MCP Registry evidence. Prefer the checksum-verified `v0.8.11` GitHub assets for an exact install.

The daily full CI run on `main` builds and tests the locked workspace, all targets, on macOS, Linux, and Windows runner environments and checks the npm and installer platform mappings. Pull requests and the merge queue run only the fast checks (formatting, Clippy, dependency policy, secret scans, and, for code changes, the npm wrapper tests). Release builds and native end-to-end acceptance are separate evidence layers; see [Platform support](docs/platform-support.md).

## Security

- **Managed dotenv replacement** -- after successful initialization, Phantom-managed dotenv values are tokens; unmanaged files, backups, logs, and external tools remain outside this claim
- **ChaCha20-Poly1305** encryption for file vault and cloud sync, **Argon2id** key derivation
- **Client-encrypted cloud vaults** -- the cloud vault API stores ciphertext; decryption happens in the authenticated client. This claim does not cover plaintext sent intentionally to deployment providers during `phantom sync`.
- **256-bit CSPRNG tokens** -- `phm_` prefix distinguishes Phantom tokens from supported real-key formats; random collisions are cryptographically negligible, not mathematically impossible
- **Proxy binds 127.0.0.1 only** -- not bound to a non-loopback interface; same-user local-process and bearer theft remain in the threat model
- **Targeted memory zeroization** for major vault retrieval, serialization, and decrypted-file buffers; some proxy lookup copies remain ordinary strings, so zeroization is defense in depth rather than a complete memory-erasure guarantee
- **Allowlist model** -- proxy only injects secrets for explicitly configured service patterns

See [SECURITY.md](SECURITY.md) for the responsible disclosure policy and [THREAT_MODEL.md](THREAT_MODEL.md) for the full threat model (assets, actors, mitigations, known gaps, cryptography summary).

## Open source and commercial offerings

| Current offering | What it covers | Commercial boundary |
|---|---|---|
| Open source ($0) | Use, modify, and distribute the local CLI, vault, proxy, MCP server, and deployment-sync workflows under MIT | No hosted entitlement or support commitment is included |
| Enterprise (written scope) | Reversible evaluation, environment-specific integration, security review, and support terms | Scope, deliverables, price, schedule, and acceptance are defined in a separate agreement |
| Government (written scope) | Bounded public-sector evaluation and integration in a named non-production environment | No authorization, certification, contract vehicle, procurement schedule, hosted service, or SLA is represented |

A Pro hosted pilot remains roadmap direction only. It is not a current public
offering, has no commissioned self-serve checkout, and has no published price
or entitlement. See the [enterprise adoption guide](docs/enterprise-adoption.md)
for shipped-versus-planned gates, or contact `mason@ashlr.ai` to discuss a
written scope.

## Links

- [phm.dev](https://phm.dev) -- Hosted site; deployment and authenticated acceptance remain separate from source
- [Documentation map](docs/README.md)
- [Getting Started Guide](docs/getting-started.md)
- [Safe delegation quickstart](docs/delegation-quickstart.md)
- [Enterprise adoption guide](docs/enterprise-adoption.md)
- [Agent delegation templates](examples/agent-delegation/README.md)
- [Examples index](examples/README.md)
- [Security Model](SECURITY.md)
- [Threat Model](THREAT_MODEL.md)
- [Roadmap](ROADMAP.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Support](SUPPORT.md)
- [Governance](GOVERNANCE.md)
- [Citation](CITATION.cff)

## Part of the Ashlr ecosystem

Phantom Secrets is one of the open-source tools from [Ashlr](https://ashlr.ai), a forward-deployed engineering company. Together they aim to be an autonomous, code-first, agent-native software factory: agents write, test, review, and ship the code, and the human acts as a passive board member. The long-term goal is open-source recursive self-improvement (RSI), where agents improve the tools they build with.

Each tool installs and runs on its own:

- **[Phantom](https://phm.dev)** (`phm`): the agent workbench. Source: [ashlrai/phantom](https://github.com/ashlrai/phantom).
- **Phantom Secrets** (`phantom`, this repo): keeps real API-key values out of agent context, so agents can call APIs without holding the keys.
- **[Locus](https://github.com/ashlrai/locus)** (`locus`): pins each agent session to one account. This repo ships only an inactive [compatibility contract](crates/phantom-locus-contract) for it today.
- **[Lexicon](https://lexicon.ashlr.ai)** (`lexicon`): fixes the words dictation gets wrong.
- **[Ashlr MD](https://md.ashlr.ai)**: a Markdown app with an MCP server.
- **[Ashlr Stack](https://stack.ashlr.ai)** (`stack`): provisions services and stores their keys in Phantom Secrets.
- **[ashlr-plugin](https://plugin.ashlr.ai/)** (`ashlr-plugin`): token-efficiency tools for Claude Code and Codex.

### How agents work on this repo

Coding agents make most changes here, through the same pull requests and CI as any contributor.

- [AGENTS.md](AGENTS.md) holds the rules agents follow: autonomy, the security floor, and how to use Phantom itself. [CLAUDE.md](CLAUDE.md) lists the build, test, lint, and format commands.
- Changes must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --all-targets --locked --no-fail-fast`. Pull request CI (the required `CI Gate`) runs format, Clippy, dependency policy, and secret scans, plus the Ubuntu tests for the affected crates and the npm wrapper tests when a change touches paths outside docs and the web app; it does not run the Rust test suite for the whole workspace. Run the Rust tests and the docs drift checks listed under [Contributing](#contributing) locally before you open a pull request; [Contribute with an agent](CONTRIBUTING.md#contribute-with-an-agent) is the full path from a fork to a merged pull request.
- Agents working here never need a vault value. They use the value-free commands (`phantom status --json`, `phantom why OPENAI_API_KEY --json`). MCP tools that write state are off by default and need approval from a trusted terminal outside the agent.
- Maintainer roles and decision authority are in [GOVERNANCE.md](GOVERNANCE.md).

## Join the mission

AshlrAI is an engineering firm. We build tools like Phantom Secrets to make our own work faster and more AI-native, then open-source them so every engineer can do the same. If you build with coding agents, build this with us.

- **Start here:** read [CONTRIBUTING.md](CONTRIBUTING.md). Your coding agent can follow [AGENTS.md](AGENTS.md) and [llms.txt](llms.txt).
- **Pick an issue:** [`good first issue`](https://github.com/ashlrai/phantom-secrets/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or [`help wanted`](https://github.com/ashlrai/phantom-secrets/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22).
- **See the whole lineup:** [ashlr.ai/open-source](https://ashlr.ai/open-source).
- **Related project:** [Spool](https://github.com/ashlrai/spool) is Ashlr's new engineering workbench.
- **Talk with us:** join the [Ashlr Engineering Lab](https://discord.gg/rtBcPuDJxG).

### Contributors

<a href="https://github.com/ashlrai/phantom-secrets/graphs/contributors">
  <img alt="Phantom Secrets contributors" src="https://contrib.rocks/image?repo=ashlrai/phantom-secrets" />
</a>

## Contributing

Focused contributions are welcome. Start with
[`CONTRIBUTING.md`](CONTRIBUTING.md), the
[examples index](examples/README.md), or a
[discussion](https://github.com/ashlrai/phantom-secrets/discussions). The
project does not assume that a `good first issue` label is populated. Follow
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), and use
[`SECURITY.md`](SECURITY.md) rather than a public issue for vulnerabilities.

The shortest path from a fork to a merged pull request, for a person or a
coding agent, is
[Contribute with an agent](CONTRIBUTING.md#contribute-with-an-agent).

Documentation drift checks. Pull request CI does not run them, so run them
locally after editing docs:

```bash
node --test scripts/release/readme-mcp-catalog.test.mjs   # MCP names vs Rust registrations
node --test scripts/docs-distribution.test.mjs            # release, channel, and quickstart claims
node --test scripts/hot-file-rule.test.mjs                # AGENTS.md hot-file rule stays in place
cargo test --locked -p phantom-secrets --test docs_command_flags_test   # CLI examples vs --help
```

`docs_command_flags_test` checks every documented `phantom` command and flag
against CLI help: fenced examples in README.md, AGENTS.md, CLAUDE.md,
mcp-registry/README.md, llms.txt, docs/llms.txt, docs/llms-full.txt, and every
top-level docs/*.md, plus inline commands in the web sources under
apps/web/src and apps/web/public/llms*.txt. Run it after changing any of them.

Also run every suite that reads the file you edited, including those in
`apps/web/tests/`: list them with `git grep -l -F <file-name> -- '*.test.*'`
and run each with `node --test <file>`. A web suite that loads a package
needs `(cd apps/web && npm ci --no-audit)` first.
That search misses two checks not named `*.test.*`: after editing
`docs/agents.md`, run `bash scripts/test-docs-agents.sh`; after editing a
file with a `<!-- fresh:begin` marker, run `node scripts/freshness/check.mjs`.

Before you push any change, run the two pre-push checks. Neither needs a
build. `CI Gate` requires the `Secret-shape scan`, and pull request CI does
not validate [`changelog.d/`](changelog.d/README.md) fragments:

```bash
node scripts/changelog-fold.mjs --check   # changelog.d/ fragment format
git diff main...HEAD | perl .github/tests/secret-shape/scrub.pl --check --allow-fixtures
```

On a fork, diff against `upstream/main` instead of `main`.

## Star history

<a href="https://star-history.com/#ashlrai/phantom-secrets&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=ashlrai/phantom-secrets&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=ashlrai/phantom-secrets&type=Date" />
    <img alt="Phantom Secrets star history" src="https://api.star-history.com/svg?repos=ashlrai/phantom-secrets&type=Date" />
  </picture>
</a>

## Telemetry

The npm wrapper schedules an install report on first run and an activity
report seven days after the last successful report. Failed sends may retry
after one hour. The payload contains schema/event, tool/version, OS/architecture,
CI/internal classification, and a random installation ID. It excludes secrets,
placeholders, paths, project names, command arguments, and raw environment
values. The native binary sends no usage reports.

Opt out with `ASHLR_TELEMETRY=0`, `PHANTOM_TELEMETRY=0`, `DO_NOT_TRACK=1`, or
`"disabled": true` in `~/.ashlr/usage-telemetry.json`. Details:
[TELEMETRY.md](https://github.com/ashlrai/phantom/blob/master/docs/TELEMETRY.md).

## License

MIT; see [LICENSE](LICENSE).
