# Vault hygiene: one small keychain, no prompts

Phantom keeps its secrets in the OS keychain. This page explains how the keychain
stays small and why no agent should ever see a Keychain password dialog.

## Why items used to sprawl

The machine-local namespace for a project (the `<id>` in the keychain service
`phantom-secrets:<id>:...`) is a hash of the canonical checkout directory. Before
this change every `git worktree` hashed to a different namespace than the repository
that owns it, so each worktree (every fleet agent checkout, every review copy)
that ran Phantom wrote its own full set of items. Older versions also wrote
several item layouts per secret (plaintext-named v0.1/v0.2 items, then hashed
F13 items, plus a per-project index) and never removed the earlier ones, and
test runs against a developer's real keychain left items for temporary
directories that no longer existed.

## What prevents it now

- **One namespace per repository.** `project_id_from_path` maps a verified
  linked worktree to the main working tree that owns it
  (`phantom_core::checkout_identity`). The mapping uses only local git metadata,
  never `.phantom.toml`, and requires the owner's `worktrees/<name>/gitdir`
  back-pointer to name this exact worktree, so a hostile repository cannot claim
  another checkout's namespace. Anything that does not verify keeps its own
  namespace. Separate clones are separate checkouts and keep separate namespaces.
- **Writes are idempotent.** A secret name in a namespace is one keychain item;
  setting it again replaces the item rather than adding another.
- **Phantom never prompts an agent.** When stdin is not a terminal (or
  `PHANTOM_KEYCHAIN_NONINTERACTIVE=1`) Phantom calls
  `SecKeychainSetUserInteractionAllowed(false)` when the process starts (the
  `phantom` CLI and the MCP server), before anything can touch the keychain:
  vault reads, the cloud sign-in token, and lease keys alike. A read that would
  have raised a dialog fails immediately with an ordinary error. If macOS
  refuses to disable dialogs, Phantom retries before opening the vault or the
  cloud credential, and stops there if it still cannot.
  Humans in a terminal can still approve the one-time access prompt; set
  `PHANTOM_KEYCHAIN_INTERACTIVE=1` to opt in elsewhere.

## Inspect and clean up

```bash
phantom vault doctor            # counts: live / orphaned / unmapped / superseded, duplicate names
phantom vault gc                # dry run (default): what would be deleted
phantom vault gc --include-superseded --names-file ~/names.txt   # dry run incl. older copies
phantom vault gc --apply --manifest ~/gc-manifest.tsv
```

Both commands read keychain **metadata only** (`security dump-keychain` without
`-d`) and delete by service and account, which needs no value access and shows
no dialog.

- **live**: the namespace hashes (current or legacy scheme) to a checkout that
  still exists under the scanned `--root` directories (default `$HOME`).
- **orphaned**: the namespace maps to a path from `--paths-file` that no longer
  exists. `gc --apply` deletes these.
- **unmapped**: no known checkout hashes to the namespace. Not proven orphaned,
  so `gc` keeps them unless you pass `--include-unmapped`. With that flag,
  both preview and apply stop if any directory or entry in the bounded scan
  cannot be read. Check each `--root` path and its permissions before retrying.
- **superseded**: the namespace hashes to a checkout that still exists, but
  the current release reads that checkout's secrets from another namespace:
  the legacy 16-hex ID, or a linked worktree's own ID from before worktrees
  shared their main checkout's namespace. Scanning a verified linked worktree
  also identifies its main checkout's legacy namespace. Nothing reads these copies.
  `gc --include-superseded` retires one only when every secret name it holds
  is also in the current, shared namespace, so the one entry Phantom reads is
  always kept. A namespace that holds a name the shared set lacks is kept and
  counted as `kept_projects`: add that secret in the main checkout first.
- **stale layouts**: a plaintext-named (v0.2) item beside the hashed item for
  the same name in a live namespace. Phantom reads the hashed one, so
  `--include-superseded` retires the plaintext copy too.

Hashed items carry no plaintext name, so `doctor` and `gc` match them against
known names: every plaintext name in the inventory, plus any names you list in
`--names-file` (one NAME per line, `#` comments allowed; never values). The
names from `phantom list --json` in the main checkout are a good source.

`--manifest` appends one `pending` row (outcome, service, account; never a
value) before each delete and one `deleted` or `failed` row after it, so a
crash leaves a record and a failed delete never reads as a deletion.

## Rule for agents

Never run `security find-generic-password`, `find-internet-password`,
`find-key`, or `dump-keychain -d` against Phantom items, and never loop over the
keychain. Read secrets through `phantom` (`phantom exec`, the MCP server). The
test `crates/phantom-cli/tests/no_direct_keychain_reads_test.rs` fails the build
if a source file in this repository shells out to those commands (including
`dump-keychain` with `-d` in any flag group), or if an entrypoint stops turning
Keychain UI off before it starts work.
