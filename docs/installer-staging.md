# Unix installer staging and cleanup

This describes the Bash installers in [`scripts/install.sh`](../scripts/install.sh)
and [`apps/web/public/install.sh`](../apps/web/public/install.sh). The two
copies differ only in the release tag they pin, so everything below holds for
both. It does not cover the PowerShell installers. The
[source map](installer-copies.md#source-map) gives each step's lines in both
copies, and the [PATH update steps](installer-path-update-steps.md) cover the
shell startup file.

## Where the stage is created

The installer stages a release beside the install directory, not inside it and
not under `TMPDIR`:

```text
<install_parent>/.<install_name>.install.XXXXXX
```

`INSTALL_DIR` defaults to `$HOME/.phantom-secrets/bin`. A `PHANTOM_INSTALL_DIR`
override must be a nonempty absolute path made of letters, digits, `_`, `.`,
`/`, `-`, and spaces; an empty override is rejected. The installer takes
`install_parent` from `dirname` and `install_name` from `basename`, creates the
parent if needed, and resolves it to its physical path with `pwd -P`, so a
symlink in the parent path changes the resulting path. The destination cannot
be the filesystem root or a symlink.

After acquiring the install lock, the installer runs
`mktemp -d "$install_parent/.${install_name}.install.XXXXXX"` and stores the
result in `stage_root`. `mktemp` replaces `XXXXXX` with a unique suffix.

| Install directory | Staging template (parent has no symlinks) |
| --- | --- |
| `$HOME/.phantom-secrets/bin` | `$HOME/.phantom-secrets/.bin.install.XXXXXX` |
| `/opt/phantom/tools` | `/opt/phantom/.tools.install.XXXXXX` |

The installer sets `umask 077`. The stage and its `download` and `candidate`
children are mode 700.

## Temporary paths

| Path | Purpose |
| --- | --- |
| `<install_parent>/.<install_name>.install.lock`, with `owner` | Lock directory and owner token, acquired before staging. A lock older than the stale timeout is renamed to `.<install_name>.install.lock.stale.<lock-token>` and removed. |
| `<install_parent>/.<install_name>.install.XXXXXX` | The stage. `download` holds the archive and its checksum sidecar. `candidate` holds the extracted binaries and the source receipt until promotion. |
| `<install_parent>/.<install_name>.backup.<stage-suffix>` | The previous install during promotion. The suffix is the stage's generated `mktemp` tail. |
| `<rc_parent>/.phantom-path.before.XXXXXX` and `.phantom-path.candidate.XXXXXX` | Snapshot and proposed replacement of the shell startup file, created only when the install directory is absent from `PATH`. See [PATH update steps](installer-path-update-steps.md). |

## Staging and promotion

1. The installer acquires the lock with an owner token and a heartbeat. A
   contender waits up to 30 seconds by default
   (`PHANTOM_INSTALL_LOCK_WAIT_SECONDS`) and may reclaim a lock that has been
   stale for more than 300 seconds (`PHANTOM_INSTALL_LOCK_STALE_SECONDS`).
   Ownership is checked again around promotion.
2. It creates the stage and its two children. The archive and its checksum
   sidecar go into `download`, not the live install.
3. It validates the one-line SHA-256 sidecar and the archive digest, requires
   exactly two regular archive members (`phantom` and `phantom-mcp`), and
   extracts into `candidate` with `tar --no-same-owner`, so a root-run install
   does not keep the release runner's uid on the binaries. It makes the
   binaries executable, checks each exact `--version` output, and writes a
   mode-600 source receipt.
4. Under the lock, an existing install directory is moved to the backup path,
   then the candidate is moved into place. Both binaries and the receipt are
   checked again at the final path. On success, the backup is moved into the
   stage as `previous-live` for cleanup. The two moves are separate, so the
   live directory can be absent for a brief interval.

## Stage creation failures

A parent or lock failure happens before the stage exists. The three stage
failures below happen before any download or promotion. The installer exits
with status 1 and runs the `EXIT` trap.

| Failing operation | Installer diagnostic | Cleanup state |
| --- | --- | --- |
| `mktemp -d` for the stage | `could not create a private staging directory in …` | `stage_root` is empty, so the trap has no stage to remove. |
| `chmod 700` on the stage | `could not secure the staging directory` | The created stage is removed if cleanup succeeds. |
| `mkdir -m 700` for `download` and `candidate` | `could not create staging directories` | A partially created tree is removed if cleanup succeeds. |

## Cleanup and rollback

The `EXIT` trap runs on normal exit and ordinary errors. HUP, INT, and TERM
exit through it with statuses 129, 130, and 143. On a nonzero exit, and only
while the installer still owns the lock, the trap tries to move a promoted
candidate to `failed-live` in the stage, then restores the backup if the live
path is absent. It then removes the stage, stops the heartbeat, and removes
the lock if its owner token still matches.

| Condition or failing operation | Effect |
| --- | --- |
| Lock ownership lost before cleanup | Both rollback moves are skipped. Stage removal is still attempted. The live directory and any backup need inspection. |
| Moving the promoted live directory to `failed-live` fails | The error is suppressed. The live path stays occupied, so the backup is not restored and remains beside it. |
| Restoring the backup to an absent live path fails | The error is suppressed. The live path may stay absent and the backup remains beside it. |
| Removing the stage with `rm -rf` fails | Under `set -e`, cleanup can stop before stopping the heartbeat or releasing the lock, and the cleanup command's status can replace the original exit status. A partly removed stage and the lock can remain, even after a successful promotion. |
| Removing the owned lock fails | Cleanup can exit with that status. The heartbeat has already stopped, but the lock can remain. A lock whose owner no longer matches is left alone. |

The rollback moves use `|| true`, so their failure does not change the exit
status or print a warning. If stage and lock removal succeed, cleanup exits
with the status captured on entry.

## Recovery limits

This is not guaranteed crash recovery. Uncatchable termination, machine
failure, filesystem errors, or lost lock ownership can leave a stage, backup,
lock, or incomplete live install. A later installer may reclaim a stale lock
but does not restore an orphaned backup. Before manual recovery, inspect the
live directory and its sibling paths, keep any backup you need, and make sure
no installer owns the lock. Do not assume a leftover stage or backup is safe
to delete.

PATH setup runs after promotion and is separate. Its temporary files are not
in the stage and the `EXIT` trap does not clean them. A handled failure removes
them and prints a warning; it does not roll back the install.

## Landing command: downloaded script

The [landing-page commands](../apps/web/src/components/landing/QuickStart.tsx)
download the installer script before running it. That temporary location is
separate from the stage above. The landing page downloads the script from a
pinned source commit, so compare that version before assuming it behaves like
the current repository installer.

| Platform | Temporary location and source | Cleanup |
| --- | --- | --- |
| macOS, Linux | `mktemp -d` creates `phantom-install.XXXXXX` under `${TMPDIR:-/tmp}`; unset or empty `TMPDIR` selects `/tmp`. The downloaded script is `install.sh` inside that directory. See [macOS](../apps/web/src/components/landing/QuickStart.tsx#L46-L58) and [Linux](../apps/web/src/components/landing/QuickStart.tsx#L107-L119). | The `EXIT` trap removes the script and then the empty directory, including on failure. Termination before the trap is installed, an uncatchable signal, or a filesystem error can leave files. |
| Windows | `Join-Path` combines `$env:TEMP` with `phantom-install-<release>-<GUID>.ps1`. See the [Windows command](../apps/web/src/components/landing/QuickStart.tsx#L74-L92). | The `finally` block removes the file and suppresses removal errors; abrupt termination can leave it behind. |

The Unix command sets `umask 077` and runs in a subshell. Its directory holds
the installer script, not the release archive or the installed binaries. The
displayed version checks use `$HOME/.phantom-secrets/bin` even when
`PHANTOM_INSTALL_DIR` changes the destination; check both binaries at the
custom destination in that case.

## Tests

`node --test scripts/installer-staging-docs.test.mjs` ties this page to both
installer copies and to the landing commands. The offline
[installer tests](../scripts/installers.test.js) inject each stage creation
failure and the rollback move failures, and check the resulting live, backup,
stage, and lock state. They use local fixtures, not a live release, and do not
establish recovery from every filesystem error or uncatchable termination.
