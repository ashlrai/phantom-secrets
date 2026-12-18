# Phantom Secrets MCP Server

<!-- mcp-name: io.github.ashlrai/phantom-secrets-mcp -->

Phantom provides value-blind secret metadata and gated lifecycle requests over
MCP stdio. Stored credential values are excluded from MCP responses. This is a
response-contract boundary, not a claim about unrelated files, processes,
tools, terminal output, provider traffic, or values pasted into a conversation.

The legacy `phantom_secrets_auto_rotate` and `phantom_rotate_with_expiry` tool
names now mean only approved local `phm_` token remaps. They never claim
provider rotation, renew credential TTL metadata, clear incidents, or sync an
unchanged credential. Team invites accept only the hosted API's `member` and
`admin` assignment roles.

## Publication status

This directory is MCP Registry publication source, not an MCP Registry
publication receipt.

Today, `server.json` names the same version as the workspace `Cargo.toml` and
both npm wrappers, and its npm package entry points at the matching
`phantom-secrets-mcp` wrapper. `scripts/release/check-version-parity.mjs`
enforces that match. The version is this tree's source candidate identity, not a
publication claim. The current verified GitHub release is
[`v0.8.11`](https://github.com/ashlrai/phantom-secrets/releases/tag/v0.8.11),
verified on 2026-11-16 at source commit
`2c93e578d8d1a8097b32c1cd89292e339681b77c`: its 19 assets and all six native
acceptance rows are bound to that immutable release by
[workflow 43947823026](https://github.com/ashlrai/phantom-secrets/actions/runs/43947823026).
This repository records no MCP Registry query after the snapshot below.
[Distribution status](../docs/distribution-status.md) holds the dated evidence
for every channel.

The exact 2026-09-29 registry snapshot, kept as history, is:

- the immutable GitHub `v0.7.9` release provides verified CLI and MCP binaries
  for six native targets from exact source
  `7a51ce512ec4aee12cc29ff859036af63fbe93db`; its 19 assets were published
  after all native rows and release attestations passed;
- the separately managed trusted Homebrew formula published the previous reviewed `v0.7.8`;
- both npm `0.7.4` wrappers were public only under `release-candidate`, while
  `latest` was `0.6.0`, and no `0.7.9` MCP Registry record was found; and
- local `server.json` stages version `0.7.9` and points at a `0.7.9` npm wrapper,
  but neither that file nor its README proves the package or registry entry was
  published.

Later rechecks updated those channel observations: on 2026-10-12 the trusted
Homebrew formula was bumped to `v0.7.9` (ashlrai/homebrew-phantom#7), and on
2026-10-26 the exact npm dist-tag endpoints returned `latest: 0.7.9` and
`release-candidate: 0.7.4` for both wrappers. Those rechecks confirm tags, not
npm-channel native acceptance. See
[distribution status](../docs/distribution-status.md) for the dated evidence.

Do not publish this manifest until the exact npm wrapper is published and
independently verified against the matching native release archives. Do not use
an unpinned npm or package-runner command to configure the current runtime.

## Verified local runtime

Install both current binaries from the
[`v0.8.11` GitHub release](https://github.com/ashlrai/phantom-secrets/releases/tag/v0.8.11).
The macOS trusted formula is separately reviewed (observed at `v0.8.13` on 2026-12-16):

```bash
brew tap ashlrai/phantom
brew trust --formula ashlrai/phantom/phantom
brew install ashlrai/phantom/phantom
phantom --version
phantom-mcp --version
```

The verified release has archives for macOS arm64/x64, glibc Linux arm64/x64,
and Windows arm64/x64. Artifact existence is not proof that every native
keychain, shell, client, or provider integration has been accepted on every
host. Review the repository's
[platform evidence](https://github.com/ashlrai/phantom-secrets/blob/main/docs/platform-support.md).

Generate client configuration from the installed local CLI:

```bash
phantom setup --client claude
phantom setup --client cursor
phantom setup --client windsurf
phantom setup --client codex
phantom setup --client gemini
```

Released `v0.8.11` records its bundled local `phantom mcp serve` command when it
can resolve that executable, otherwise it looks for local `phantom-mcp`. Setup
has no network package-runner fallback and fails closed when no local MCP
runtime is available. Install both verified `v0.8.11` GitHub release binaries and inspect the
generated command.

Manual stdio configuration can call the reviewed local executable:

```json
{
  "mcpServers": {
    "phantom": {
      "command": "phantom",
      "args": ["mcp", "serve"],
      "transport": "stdio"
    }
  }
}
```

Prefer an absolute executable path where the client supports it.

## Exact current-source tool catalog

The staged `server.json` contains exactly 54 unique tool names generated from
the current Rust server declarations in `crates/phantom-mcp/src/server.rs`.
`crates/phantom-mcp/src/tools/mod.rs` declares helper and parameter modules, not
the tool catalog. Run `node --test scripts/release/readme-mcp-catalog.test.mjs`
to compare source registrations, this list, the README catalog, agent guidance,
and the staged JSON without opening a vault or starting a server.
The installed runtime's `tools/list` response
remains canonical for that binary.

<!-- tool-catalog:start -->
1. `phantom_add_secret`
2. `phantom_add_secret_interactive`
3. `phantom_apply_expiry_policy`
4. `phantom_audit_alerts`
5. `phantom_audit_analytics`
6. `phantom_audit_anomalies`
7. `phantom_audit_anomalies_realtime`
8. `phantom_audit_export_report`
9. `phantom_audit_hotspot_alerts`
10. `phantom_audit_incidents`
11. `phantom_audit_recent`
12. `phantom_audit_stats`
13. `phantom_capability`
14. `phantom_check`
15. `phantom_cloud_pull`
16. `phantom_cloud_push`
17. `phantom_cloud_status`
18. `phantom_compliance_status`
19. `phantom_copy_secret`
20. `phantom_do`
21. `phantom_doctor`
22. `phantom_env`
23. `phantom_expiry_enforce`
24. `phantom_init`
25. `phantom_leak_incidents_realtime`
26. `phantom_list_secrets`
27. `phantom_list_with_expiry`
28. `phantom_remove_secret`
29. `phantom_rotate`
30. `phantom_rotate_promote`
31. `phantom_rotate_provider`
32. `phantom_rotate_with_candidate`
33. `phantom_rotate_with_expiry`
34. `phantom_rotation_schedule_next`
35. `phantom_secret_rotation_due`
36. `phantom_secrets_auto_rotate`
37. `phantom_secrets_expiry_check`
38. `phantom_setup_workspace`
39. `phantom_status`
40. `phantom_sync`
41. `phantom_team_create`
42. `phantom_team_invite`
43. `phantom_team_key_publish`
44. `phantom_team_list`
45. `phantom_team_members`
46. `phantom_team_vault_pull`
47. `phantom_team_vault_push`
48. `phantom_unwrap`
49. `phantom_validate_all`
50. `phantom_validate_secret`
51. `phantom_validation_history`
52. `phantom_validation_schedule`
53. `phantom_why`
54. `phantom_wrap`
<!-- tool-catalog:end -->

The exact input schemas and effect descriptions are in `server.json`. Some
tools are reads; others can mutate local state, contact providers, persist
metadata, dispatch configured notifications, or create trusted-terminal
requests. A value-free response does not make an operation read-only. Preserve
the live confirmation and approval requirements and review the exact target.

Key authority boundaries:

- `phantom_add_secret` is deprecated and refuses plaintext values through MCP;
  `phantom_add_secret_interactive` creates a trusted-terminal flow.
- `phantom_do` proposes a closed action and does not execute it.
- `phantom_setup_workspace` can propose and request setup, but MCP cannot claim
  or apply the trusted-terminal request.
- Provider enrollment and live issuance/refresh/renewal/rotation/revocation are
  hard-denied before credential and network access in this release, including from
  MCP. Protocol source and exact test mocks confer no Locus, broker,
  deployment, provider, or production execution authority.
- Cloud, validation, rotation, sync, team, scheduling, report-saving, and alert
  paths can have network or persistent effects when their gates are satisfied.

## Token and vault boundary

`phantom init` moves selected values from managed dotenv files into a configured
local vault and writes `phm_` mappings. Client headers and bodies never resolve
those mappings. An authenticated proxy bearer can authorize exact configured
routes, which inject their own route-owned vault value into a fixed auth
header; rotate exposed mappings and bearers.

These tools expose source-backed protocols, not evidence of a commissioned
public service. Cloud and team requests require a separately verified
deployment and account entitlement; the public hosted service is not currently
commissioned for authenticated use.

Personal Phantom Cloud push/pull can retain a client-encrypted backup for
recovery on the same machine while its keychain-held cloud encryption key
remains available. It is not currently a general cross-machine recovery path.

For each team push, every registered member included in the push receives a
wrapped key share capable of decrypting that vault. Owner and admin roles gate
invitations, but there is no per-secret access partition. Removing a member from
organizational metadata does not revoke a share already distributed to that
member. Offboarding requires rotating affected provider credentials and
publishing a new vault to the intended fixed membership.

## Registry operator workflow

Publication is a separate, authorized release operation. Before invoking the
publisher:

1. Confirm the exact npm package version is live and independently installable.
2. Verify the wrapper downloads only matching attested native archives.
3. Confirm `server.json` names that exact package version and its 54-tool schema
   matches the reviewed runtime.
4. Authenticate the MCP publisher in a trusted operator terminal.
5. Obtain separate authorization for the exact registry version and then
   reconcile the published entry.

These prerequisites do not indicate that npm or MCP Registry publication has
occurred.

## Part of the Ashlr ecosystem

Phantom Secrets is one of the open-source tools from [Ashlr](https://ashlr.ai).
Together they aim to be an autonomous, code-first, agent-native software
factory: agents write, test, review, and ship the code, and the human acts as a
passive board member. The long-term goal is open-source recursive
self-improvement (RSI), where agents improve the tools they build with.

This server is the MCP side of the `phantom` CLI. Phantom Secrets keeps real
API-key values out of agent context, so agents can call APIs without holding
the keys. The other tools (Phantom, Locus, Lexicon, Ashlr MD, Ashlr Stack, and
ashlr-plugin) each install and run on their own; see the
[ecosystem list](https://github.com/ashlrai/phantom-secrets#part-of-the-ashlr-ecosystem).
Coding agents make most changes to this repository through normal pull requests
and CI; see
[how agents work on this repo](https://github.com/ashlrai/phantom-secrets#how-agents-work-on-this-repo).

## License

MIT
