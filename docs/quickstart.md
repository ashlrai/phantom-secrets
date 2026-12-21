# Landing-page quickstart

The [install panel](https://phm.dev/secrets#install) on the Secrets product
page is rendered by
[`QuickStart.tsx`](../apps/web/src/components/landing/QuickStart.tsx), and its
copy controls by
[`CopyButton`](../apps/web/src/components/landing/CopyButton.tsx). The release
tag, pinned source commit, and installer digests come from
[`public-release.ts`](../apps/web/src/lib/public-release.ts); this guide writes
them as `<release tag>`, `<pinned source commit>`, and
`<pinned installer digest>` so nothing here is a copyable command. Use the page
for the current commands, and review the linked installer source and the
[installation guide](getting-started.md#exact-github-assets-macos-linux-and-windows)
before running one. This guide describes the panel; it is not a record of an
installation. Keep secret values and managed mappings out of agent context,
public output, and review notes.

## Platform cards

The operating-system selector, a group named "Choose an operating system",
lists **macOS**, **Windows**, and **Linux** in that order. macOS is selected
initially; selecting another button replaces the visible card, so only one
platform card is shown at a time. Each card has a vault label and description,
archive and SHA-256 sidecar links for two architectures, a "View exact
installer source" link, one copyable command labeled "Download, verify,
install, and check both binaries", and a caveat.

| Platform | Vault label | Archives | Shell, installer, prompt | Download and digest check | Installed version checks | Caveat |
|---|---|---|---|---|---|---|
| macOS | Keychain when available | Apple Silicon: `phantom-aarch64-apple-darwin.tar.gz`; Intel: `phantom-x86_64-apple-darwin.tar.gz` | Bash, `install.sh`, `$` | `curl` with HTTPS and TLS restrictions; `shasum -a 256 -c -` | `$HOME/.phantom-secrets/bin/phantom` and `phantom-mcp` | The release is not notarized; inspect the pinned script and verify its checksum before any policy-dependent unblock. |
| Windows | Credential Manager when available | ARM64: `phantom-aarch64-pc-windows-msvc.zip`; x64: `phantom-x86_64-pc-windows-msvc.zip` | PowerShell, `install.ps1`, `PS>` | `Invoke-WebRequest`; `Get-FileHash -Algorithm SHA256` | `$env:USERPROFILE\.phantom-secrets\bin\phantom.exe` and `phantom-mcp.exe` | Archives are not Authenticode-signed; unblock only after checksum verification and when local policy permits it. |
| Linux | Keyutils initially | ARM64: `phantom-aarch64-unknown-linux-gnu.tar.gz`; x64: `phantom-x86_64-unknown-linux-gnu.tar.gz` | Bash, `install.sh`, `$` | `curl` with HTTPS and TLS restrictions; `sha256sum -c -` | `$HOME/.phantom-secrets/bin/phantom` and `phantom-mcp` | Keyutils is session-persistent, not reboot-persistent; desktop users can migrate to Secret Service, and headless encrypted-file use needs a managed passphrase. |

The `$` and `PS>` prompts are display-only: they are not part of the command,
and the copy control copies the command without them. The installer selects
the architecture: Apple Silicon or Intel on macOS, ARM64 or x64 on Windows and
Linux. The macOS card names Keychain, and the Windows card names current-user
Credential Manager, when available; the Linux card names keyutils as the
initial vault. Linux releases are GNU targets with a
glibc 2.35 symbol ceiling; musl and Alpine builds are not published.

Beneath every card, the shared installation note says the command downloads
the installer source from the pinned source commit, verifies its fixed digest,
and only then runs the local file. It says the scripts verify the selected
archive's adjacent checksum, exact two-binary shape, and versions before
promoting it into a user-owned install directory, and it links the
[platform installation guide](getting-started.md#exact-github-assets-macos-linux-and-windows).

## Platform commands

Each card's command runs before the two shared numbered steps. Use Bash for
the macOS and Linux commands and PowerShell for the Windows command.

### macOS

1. The command starts a subshell, enables failure checks with
   `set -euo pipefail`, and sets a restrictive `umask` (`umask 077`). It
   creates a unique `phantom-install.XXXXXX` directory with `mktemp -d` under
   `TMPDIR`, or `/tmp` if `TMPDIR` is unset or empty, assigns `install.sh`
   inside it, and installs an exit trap before the download.
2. It downloads `install.sh` from the pinned source commit over HTTPS, then
   checks the script's fixed SHA-256 digest with `shasum -a 256 -c -`. A
   failed check stops the command before the installer runs.
3. Only after that check succeeds does the verified script run, with `bash`.
   It selects Apple Silicon or Intel and checks the archive's adjacent
   checksum, two-binary shape, and versions before promoting the binaries to
   the user-owned install directory.
4. It checks both installed binaries' versions, `phantom --version` and
   `phantom-mcp --version`, by their explicit paths under
   `~/.phantom-secrets/bin`. On subshell exit, including after a failure once
   the trap is installed, the trap attempts to remove the script and then the
   empty staging directory. Cleanup is not guaranteed, and the staging
   directory is not the install directory.

### Windows

1. The PowerShell block sets errors to stop execution, so it stops on errors,
   and assigns a unique temporary installer file path under `$env:TEMP`.
   Assigning the path creates neither a file nor a Unix-style staging
   directory.
2. Inside `try`, it downloads `install.ps1` from the pinned source commit and
   compares its SHA-256 digest with the fixed expected digest using
   `Get-FileHash -Algorithm SHA256`. A mismatch stops execution before the
   installer runs.
3. The block then runs the verified installer: the verified script runs,
   selects ARM64 or x64, and checks the archive's adjacent checksum,
   two-binary shape, and versions before promoting the binaries to the
   user-owned install directory.
4. It checks both installed executables' versions under
   `$env:USERPROFILE\.phantom-secrets\bin`, with a failure check after each
   invocation. Then `finally` attempts to remove the temporary installer
   file, including after an error inside `try`; removal errors are suppressed,
   so removal is not guaranteed.

### Linux

1. The command starts a subshell, enables failure checks with
   `set -euo pipefail`, and sets a restrictive `umask` (`umask 077`). It
   creates a unique `phantom-install.XXXXXX` directory with `mktemp -d` under
   `TMPDIR`, or `/tmp` if `TMPDIR` is unset or empty, assigns `install.sh`
   inside it, and installs an exit trap before the download.
2. It downloads `install.sh` from the pinned source commit over HTTPS, then
   checks the script's fixed SHA-256 digest with `sha256sum -c -`. A failed
   check stops the command before the installer runs.
3. Only after that check succeeds does the verified script run, with `bash`.
   It selects ARM64 or x64 and checks the selected archive's adjacent
   checksum, two-binary shape, and versions before promoting the binaries to
   the user-owned install directory.
4. It checks both installed binaries' versions, `phantom --version` and
   `phantom-mcp --version`, by their explicit paths under
   `~/.phantom-secrets/bin`. On subshell exit, including after a failure once
   the trap is installed, the trap attempts to remove the script and then the
   empty staging directory. Cleanup is not guaranteed, and the staging
   directory is not the install directory.

The initial keyutils vault is session-persistent, not reboot-persistent. For
the encrypted-file backend, configure its managed passphrase before the first
project is protected and keep it out of agent process inheritance.

## Shared numbered steps

After the selected card and installation note, two numbered steps appear for
every platform. Their command panels use the default `$` prompt, including on
Windows.

1. **Verify both `<release tag>` binaries.** `phantom --version` and
   `phantom-mcp --version` are PATH-based checks that both binaries report the
   pinned public version. They are separate from the installed-path checks
   already in the platform command.
2. **Protect one supported project.** From an owned Git repository, keep an
   independent provider recovery copy and start with a supported HTTP API key,
   not a database connection string. Run `phantom init` to store detected
   values in the vault and rewrite the managed dotenv.

The receipts beside both steps are labeled illustrative: actual vault backends
and local findings vary, and release artifact evidence does not establish every
local shell, policy, or credential-store state. See [getting started](getting-started.md) for the complete workflow and the
manual archive installation.

## Temporary staging and cleanup

The panel's temporary space holds only the downloaded installer script.
Selecting or copying a
command creates nothing: selecting a platform, displaying a command, or
copying it does not create a directory. The effects below happen when a
command is run. The staging area is separate from the installed binaries and
from the installer's own archive staging, which
[installer staging](installer-staging.md) covers with its recovery limits.

### macOS

Each run of the install command starts a Bash subshell with
`set -euo pipefail` and `umask 077`, then runs `mktemp -d` before downloading
anything:

```sh
phantom_stage="$(mktemp -d "${TMPDIR:-/tmp}/phantom-install.XXXXXX")"
```

`mktemp -d` creates a new, unique directory with the prefix
`phantom-install.`. The parent is `TMPDIR`, or `/tmp` if `TMPDIR` is
unset or empty. A nonempty `TMPDIR` must name a usable existing parent:
the command does not retry with `/tmp`, so there is no retry if creation
fails. An unusable `TMPDIR` is not retried under `/tmp`; it does not trigger a retry. Quoting allows spaces in the
path. The command assigns `install.sh` in that directory and installs this
`EXIT` trap before `curl` downloads the script:

```sh
trap 'rm -f -- "$phantom_installer"; rmdir -- "$phantom_stage" 2>/dev/null || true' EXIT
```

The command then verifies the script with `shasum -a 256 -c -`, runs it, and
checks both installed binaries. The directory is staging for the installer
script, not the installation destination.

On subshell exit, including failures after the trap is installed, the trap
attempts `rm -f` on the script and then, if reached, `rmdir` on the
empty directory. `rmdir` removes the directory only if it is empty.
Directory removal errors are suppressed, and `|| true` keeps a failed
`rmdir` from failing the trap. There is no recursive removal and no cleanup
success receipt in the component. Cleanup is best effort:
interruption before trap installation,
failure between directory creation and trap installation, termination that
prevents the trap from running, filesystem errors, or
extra directory contents can leave artifacts. The extra contents stay
behind, since the trap removes only `install.sh`:
extra files can leave artifacts.
The trap does not remove the installed binaries.

### Windows

The displayed PowerShell install command does not create a temporary directory.
It constructs a GUID-based `phantom-install-<release>-<guid>.ps1` installer
**file path** under the existing `$env:TEMP`; assigning that path
creates neither a directory nor a file. The displayed command
creates no staging directory and specifies no
fallback for `$env:TEMP`. Inside `try`, `Invoke-WebRequest` downloads the
installer to the path, `Get-FileHash` verifies its SHA-256 digest before it
runs, and the command checks both installed executables.

The `finally` block attempts to remove the file with
`Remove-Item -LiteralPath $Installer -Force -ErrorAction SilentlyContinue`,
including after an error inside `try`. Removal errors are suppressed, so
cleanup is not guaranteed. The block has no fallback for `$env:TEMP`, and it
does not remove that parent directory or report successful cleanup. An error before `try`, an interruption that
prevents `finally` from running, or a removal failure can leave the file
behind.

### Linux

Each run of the install command creates its own directory at the same point
and with the same `umask 077`, `mktemp -d`
template, parent selection, and fallback as macOS:

```sh
phantom_stage="$(mktemp -d "${TMPDIR:-/tmp}/phantom-install.XXXXXX")"
```

It stages `install.sh` in that directory, under `TMPDIR` or `/tmp` when
`TMPDIR` is unset or empty, with the prefix `phantom-install.`. It installs the
same `EXIT` trap before downloading, which attempts `rm -f` on the script and
then `rmdir` on the empty directory on exit. It runs the installer only after
verifying the script with `sha256sum -c -`, then checks both installed
binaries. The same best-effort cleanup and limits described for macOS apply:
the same best-effort removal, no recursive cleanup, and no success receipt.

### Temporary parent and fallback

Both Unix commands quote the template, so spaces and shell glob characters in
the parent are treated literally. A relative `TMPDIR` is relative to the shell's
current working directory. The parent must already exist and be writable: an
invalid nonempty `TMPDIR` makes `mktemp` fail before the download instead
of retrying under `/tmp`.
Windows instead uses a temporary installer file under `$env:TEMP`, which its
`finally` block attempts to remove while it suppresses removal errors; it does
not use this directory template or specify a fallback in the displayed command.

| Platform | Temporary name and parent | Environment-variable fallback |
| --- | --- | --- |
| macOS | `mktemp -d` creates a directory with the prefix `phantom-install.` under `TMPDIR`, using the template `phantom-install.XXXXXX`; the six `X` characters are replaced. | `${TMPDIR:-/tmp}` selects `/tmp` when `TMPDIR` is unset or empty. |
| Windows | No temporary directory is created by the displayed command. An installer file path under `$env:TEMP` has the prefix `phantom-install-`, followed by the release tag and a GUID, and ends in `.ps1`. | The displayed command specifies no fallback for `$env:TEMP`. |
| Linux | `mktemp -d` creates a directory with the prefix `phantom-install.` under `TMPDIR`, using the template `phantom-install.XXXXXX`; the six `X` characters are replaced. | `${TMPDIR:-/tmp}` selects `/tmp` when `TMPDIR` is unset or empty. |

### Later commands and scope

The separately displayed `phantom --version` and `phantom-mcp --version`
commands check the binaries on `PATH`, and `phantom init` starts a separate
project and vault operation. Their command line does not explicitly create a
temporary directory: the later command blocks have
no explicit staging directory or cleanup in the component. That does not rule
out internal temporary files or directories created by the invoked programs. The invoked
installers also manage their own archive staging, separate from the panel's
script staging.

### Leftovers

Cleanup does not uninstall Phantom or undo a successful install, and the
commands do not report a cleanup receipt. For a suspected leftover, identify
the exact `phantom-install.*` directory or `.ps1` file under the temporary
parent that run used, check its contents and ownership, and confirm it belongs
to a finished run before removing it. Another installation may still be using
its staging files, and unexpected files in the directory need investigation
before cleanup.

## Staging snippets compared

The three platform cards display **two** distinct staging snippets: a Bash
subshell shared by the macOS and Linux cards, and a PowerShell block on the
Windows card. In `QuickStart.tsx`, the Unix staging command has **two**
occurrences: the `command` array of the macOS entry in `PLATFORMS`, and the
`command` array of the Linux entry. The selected card's copy control renders
that entry's `command` text and copies the same string. The Windows card
stages a temporary installer file under `$env:TEMP` and contains no `mktemp`
staging command, so it does not create a staging directory. The two staging
directory creation commands **match exactly**; cleanup of what they create is
not guaranteed.

### Snippet one: the Unix subshell (macOS and Linux)

Both Unix cards display the same twelve-line subshell. Eleven of its lines are
shared verbatim; only the checksum line differs, so the macOS and Linux cards
are not byte-identical even though their staging snippet is shared:

```sh
(
set -euo pipefail
umask 077
phantom_stage="$(mktemp -d "${TMPDIR:-/tmp}/phantom-install.XXXXXX")"
phantom_installer="$phantom_stage/install.sh"
trap 'rm -f -- "$phantom_installer"; rmdir -- "$phantom_stage" 2>/dev/null || true' EXIT
curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 --output "$phantom_installer" https://raw.githubusercontent.com/ashlrai/phantom-secrets/<pinned source commit>/scripts/install.sh
printf '%s  %s\n' <pinned installer digest> "$phantom_installer" | shasum -a 256 -c -   # macOS only
printf '%s  %s\n' <pinned installer digest> "$phantom_installer" | sha256sum -c -      # Linux only
bash "$phantom_installer"
"$HOME/.phantom-secrets/bin/phantom" --version
"$HOME/.phantom-secrets/bin/phantom-mcp" --version
)
```

The only platform-specific line is the checksum step: macOS pipes the pinned
digest to `shasum -a 256 -c -`, and Linux pipes the same digest to
`sha256sum -c -`.

### Snippet two: the Windows PowerShell block

The Windows card displays an eighteen-line block; no line in it is shared
verbatim with the Unix subshell:

```powershell
& {
$ErrorActionPreference = 'Stop'
$Installer = Join-Path $env:TEMP ('phantom-install-<release tag>-{0}.ps1' -f [Guid]::NewGuid().ToString('N'))
try {
  Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/ashlrai/phantom-secrets/<pinned source commit>/scripts/install.ps1' -OutFile $Installer
  $Expected = '<pinned installer digest>'
  $Actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Installer).Hash.ToLowerInvariant()
  if ($Actual -ne $Expected) { throw 'Phantom installer checksum mismatch' }
  & $Installer
  if (-not $?) { throw 'Phantom installer failed' }
  & "$env:USERPROFILE\.phantom-secrets\bin\phantom.exe" --version
  if (-not $?) { throw 'Phantom CLI verification failed' }
  & "$env:USERPROFILE\.phantom-secrets\bin\phantom-mcp.exe" --version
  if (-not $?) { throw 'Phantom MCP verification failed' }
} finally {
  Remove-Item -LiteralPath $Installer -Force -ErrorAction SilentlyContinue
}
}
```

### Shared steps, platform-specific lines

| Step | Unix line(s) | Windows line(s) |
|---|---|---|
| Group the block | `(` … `)` | `& {` … `}` |
| Stop on failure | `set -euo pipefail` | `$ErrorActionPreference = 'Stop'` |
| Restrict staging permissions | `umask 077` | none |
| Unique staging under the temp root | `mktemp -d` creates a `phantom-install.XXXXXX` directory under `${TMPDIR:-/tmp}` | `Join-Path $env:TEMP` names a `phantom-install-<release tag>-<GUID>.ps1` file; nothing is created yet |
| Name the staged installer | `phantom_installer="$phantom_stage/install.sh"` | `$Installer = Join-Path …` (the same line as staging) |
| Arm cleanup before downloading | `trap 'rm -f …; rmdir …' EXIT` | `try {` … `} finally {` … `Remove-Item -LiteralPath $Installer -Force -ErrorAction SilentlyContinue` … `}` |
| Download the pinned script | `curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 --output "$phantom_installer"` for `install.sh` | `Invoke-WebRequest -Uri '…install.ps1' -OutFile $Installer` |
| Verify the fixed SHA-256 digest | `printf '%s  %s\n' <pinned installer digest> "$phantom_installer"` piped to `shasum -a 256 -c -` (macOS) or `sha256sum -c -` (Linux) | `$Expected`/`$Actual` compared after `Get-FileHash -Algorithm SHA256`; a mismatch throws |
| Run the verified installer | `bash "$phantom_installer"` | `& $Installer` plus `if (-not $?) { throw 'Phantom installer failed' }` |
| Check both installed binaries | `"$HOME/.phantom-secrets/bin/phantom" --version` and `phantom-mcp` | `& "$env:USERPROFILE\.phantom-secrets\bin\phantom.exe" --version` and `phantom-mcp.exe`, each followed by a throw guard |

Lines without a direct counterpart:

- Unix only: `umask 077`; the `${TMPDIR:-/tmp}` fallback (the Windows block
  specifies no `$env:TEMP` fallback); and the `rmdir` of the empty staging
  directory, since Windows stages a file and has no directory to remove.
- Windows only: the `$Expected`/`$Actual` digest variables and the three
  `if (-not $?) { throw … }` guards (the subshell relies on `set -e`
  instead), and `[Guid]::NewGuid()` file naming, where Unix uses `mktemp`'s
  `XXXXXX` template.

Both snippets stage the installer under the temporary root with a unique
per-invocation name, download the script pinned to the release source commit,
verify its fixed SHA-256 digest before executing it, run it, check both
installed binaries' versions, and attempt cleanup on every exit path with
errors suppressed. The staging location is not the install directory, and its
cleanup does not uninstall the binaries.

### Keeping the two Unix occurrences consistent

The two `command` arrays are independent source lists, so an edit to one
occurrence can silently drift from the other. Compare the two displayed
commands line by line. Exactly one line may differ: the checksum line, which
must keep `shasum -a 256 -c -` on macOS and `sha256sum -c -` on Linux. Every
other line must match byte for byte, in order, quotes included. The check
fails when any other line differs, when the checksum tools match or swap, or
when the staging command stops appearing in exactly those two occurrences.
Run the automated form from `apps/web`:

```sh
node --test tests/quickstart-staging-copy-check.test.cjs
```

## Copying a command

The selector offers macOS, Windows, and Linux; macOS is selected initially, and
Windows and Linux select their own cards. Its buttons can be reached with Tab
and activated with Enter or
Space. The installer command sits in a taller, dark copyable panel with smaller
text inside the selected card, below the selector and archive links. The two
shared numbered steps sit below the card and installation note as compact,
light command controls that check both binaries on PATH and then run
`phantom init`; their receipts are labeled illustrative, and on narrow screens
each receipt moves below its instruction.

Each panel is one multiline command block: its original
line breaks and indentation are preserved, while long lines may wrap visually to fit. A visual
wrap does not add a line break to the command. The `$` prompt on macOS and
Linux, or `PS>` on Windows, is a display cue at the start of the block. The
shared steps use the default `$` prompt, including on Windows.

Activate the panel to copy the entire block, with its original line breaks, to
the clipboard without the decorative prompt. The control reports whether
copying succeeded; if it fails, select and copy the command text manually,
without the prompt. The receipt is separate from the command and is not copied
with it.

Before running a copied command:

- [ ] Select your operating system: **macOS** is selected initially; choose
      **Windows** or **Linux** when appropriate. Use Bash on macOS or Linux and
      PowerShell on Windows.
- [ ] Copy the entire command with the copy control. If you select it
      manually, leave out the displayed `$` or `PS>` prompt, and preserve
      newlines, straight quotes, dollar signs, and parentheses; do not retype
      them as typographic quotes or paste the block into another shell.
- [ ] On macOS and Linux, keep the quotes around
      `"${TMPDIR:-/tmp}/phantom-install.XXXXXX"`, `"$phantom_installer"`,
      `"$phantom_stage"`, and the installed paths; they keep paths containing
      spaces together. The single-quoted `trap` defers expansion until exit;
      keep the surrounding subshell, `set -euo pipefail`, and `umask 077`.
- [ ] On Windows, keep the PowerShell single-quoted literals, the `&` call
      operators, and the double-quoted installed paths. The block uses a
      unique file under `$env:TEMP`, and `-LiteralPath` for its hash and
      cleanup.
- [ ] Confirm the command verifies the script's fixed SHA-256 digest
      before executing it: `shasum -a 256 -c -` on macOS, `sha256sum -c -` on Linux,
      and `Get-FileHash -Algorithm SHA256` on Windows. Stop on a failure; do
      not bypass the check.
- [ ] Afterwards, the exit trap attempts to remove the installer and then its
      empty staging directory once the trap is installed, and on Windows
      `finally` attempts to remove the temporary installer file. Cleanup is
      not guaranteed, and these temporary locations are
      not the install directory.
- [ ] Check both versions with `phantom --version` and
      `phantom-mcp --version` before running `phantom init`.

## Review checklists

Use these checklists after a copy, layout, or installer change. Check all
three cards at desktop and narrow widths, and record the platform, browser,
viewport, zoom, input method, assistive technology, and any unclear or
mismatched text. Record any platform behavior that could not be verified
rather than claiming a successful installation.

### Rendering

1. Open `/secrets#install` locally or on the site. At a desktop width and at
   320px and 375px viewport widths, select each platform and confirm its card,
   targets, source link, caveat, and selected state match the
   [platform cards](#platform-cards) table.
2. Read each installer panel top to bottom. Confirm the
   original line breaks and indentation remain readable, especially the
   Windows `try` and `finally` blocks. Long lines may wrap visually, but no text should be clipped,
   overlap, or force horizontal page scrolling.
3. Copy each command into a plain-text editor without running it. Compare its
   line breaks and indentation with the panel; visual wrapping must not insert
   extra newlines, and the `$` or `PS>` prompt must be absent. Check the two
   shared command panels and their illustrative receipts the same way.

### Accessibility

This is a review procedure, not a claim of conformance or a substitute for
user testing.

#### Controls inventory

- Three platform buttons named "macOS", "Windows" and "Linux" inside the group
  named "Choose an operating system". Each exposes `aria-pressed`.
- Per selected card: two archive links named "Download Phantom [release] for
  [platform] [architecture]", two checksum links named "Download the SHA-256
  checksum for Phantom [release] on [platform] [architecture]", a
  "View exact installer source" link, and one copy control whose name starts with
  "Copy command:" followed by the full installer command.
- A "platform installation guide" link in the install note, and two more copy
  controls in the numbered steps, each named "Copy command:" plus its command.

No two buttons or links may share an accessible name: each copy control's
name is distinct because it embeds its command.

#### Headings and structure

- [ ] The install region is named by its `h2`, "Install on your OS. Then
      protect one project.", through `aria-labelledby`.
- [ ] Each selected card has an `h3`, followed by the `h3` step headings
      "Verify both [release] binaries" and "Protect one supported project" in
      an ordered list. The decorative step numbers and platform icon are
      hidden from assistive technology.
- [ ] Receipts are labeled illustrative and distinguishable from instructions
      and actual local results.

#### Platform selection

- [ ] macOS starts selected and exactly one button is pressed after each
      selection. Activating the selected platform leaves it pressed: the
      buttons single-select, they do not toggle off. The selector is a group
      of buttons, not a tablist; do not expect arrow-key tab behavior.
- [ ] Unselected cards leave the accessibility tree entirely (they are
      unmounted, not visually hidden), so they leave no tab stops, headings,
      or stale announcements. The selector buttons stay mounted, in order.
- [ ] Keyboard focus stays on the activated button. The changed card is not a
      live announcement, so navigate to it to review it.

#### Command readability

- [ ] Read the entire installer command on every card, including punctuation,
      at narrow viewports and zoom. Inspect contrast and text size, including
      the smaller installer command.
- [ ] The visible prompt and copy icon are decorative (`aria-hidden`). The
      copy controls' names are long by design; confirm the assistive
      technology does not truncate them.
- [ ] Test clipboard success and failure: the polite `aria-live` status
      reports "Copied" or "Copy failed; select the command manually". If
      copying fails, the command text can still be selected manually.

#### Keyboard access

- [ ] With no mouse, Tab and Shift+Tab reach the platform buttons, archive
      and checksum links, installer source, command controls, guide link, and
      both step commands in a sensible order, with visible focus.
- [ ] Enter and Space activate platform and copy buttons, and Enter follows
      links. Confirm focus remains on the activated button after selection and
      copying, and that continuing Tab from a platform button reaches the
      newly displayed card.
- [ ] A keyboard-initiated copy produces the same polite status as a pointer
      click, and the status clears on its own.
- [ ] Repeat with a screen reader and at a narrow viewport or increased zoom:
      DOM tests alone cannot verify announcements, focus visibility, wrapping,
      or manual text selection.

### Reader checklist

- [ ] Architecture labels match the card: macOS has Apple Silicon and Intel;
      Windows and Linux each have ARM64 and x64, each with an archive link and
      a SHA-256 sidecar link.
- [ ] Each card's vault and caveat are clear, and the decorative `$` or `PS>`
      prompt is not part of the copied command.
- [ ] A reader can follow the order: download the pinned script, verify its
      digest (`shasum -a 256 -c -`, `sha256sum -c -`, or
      `Get-FileHash -Algorithm SHA256`), run it only after verification, then
      check both installed binaries. The copy control is reachable by keyboard
      at narrow widths.
- [ ] Staging under `TMPDIR` (or `/tmp` when it is unset or empty) and the
      exit trap that runs after the trap is installed are distinguishable from
      the Windows file under `$env:TEMP` and its `finally` cleanup. Cleanup is
      best effort, not guaranteed; another install may still be using a
      leftover's files.
- [ ] The later PATH checks and `phantom init` are distinguishable from the
      platform command. Receipts are illustrative.

### Copy questions

These are questions for the page owner, not reports of a failure.

- **Starting point:** Is it clear that selecting an OS and running its command
  comes before the numbered steps, though the card is unnumbered? Should each
  command's shell be named beside the copy control?
- **Download choice:** Can a reader tell when to use an architecture archive
  and sidecar instead of the copyable installer command?
- **Selection and copying:** Is it obvious which OS is selected and that the
  visible prompt is not part of the copied command?
- **Trust and order:** Can readers distinguish the pinned script digest from
  the archive's adjacent checksum, and see that the script is verified before
  execution?
- **Trust and policy:** Are the signing caveats understandable, and does the
  reader know what to do if verification fails or local policy prohibits use?
- **Version checks:** Does the page explain why versions are checked again on
  PATH after the installed-path checks, and what to do if a command resolves to
  another installation?
- **First project:** Can a reader find what counts as a supported HTTP API key
  and how to keep an independent provider recovery copy before `phantom init`
  without exposing its value?
- **Vault choice:** Can Linux users tell whether session-persistent keyutils
  meets their needs and find the managed-passphrase setup before init?
- **Vault and recovery:** Is the passphrase kept out of agent process
  inheritance, and are users told to preserve a recovery copy?
- **Temporary files:** Do the Unix commands explain `TMPDIR` staging and the
  exit trap, and Windows its `$env:TEMP` file and `finally`, as cleanup that
  is not guaranteed?
- **Evidence and results:** Are the illustrative receipts kept distinct from
  release evidence and from the reader's own results?
- **Result and cleanup:** Will readers understand that best-effort cleanup is
  not a confirmation that installation or project protection succeeded?

### Maintenance

- [ ] **Platform labels:** Select macOS, Windows, and Linux in turn and check
      the selected label, card heading, architecture labels, links, prompt,
      vault description, and caveat against the source and current release
      evidence, including accessible names.
- [ ] **Displayed command order:** For each card, confirm verification still
      precedes execution, then that the PATH-based `phantom --version` and
      `phantom-mcp --version` checks precede `phantom init`.
- [ ] **Cleanup wording:** On macOS and Linux, the `EXIT` trap attempts to
      remove the installer and then the empty staging directory; on Windows,
      `finally` attempts to remove the temporary
      installer file. Cleanup is not guaranteed, and neither location is the
      install directory or an uninstall.
- [ ] **Related guidance:** Update the [platform commands](#platform-commands),
      [staging and cleanup](#temporary-staging-and-cleanup), and
      [staging comparison](#staging-snippets-compared) here, and the
      [installation guide](getting-started.md#exact-github-assets-macos-linux-and-windows).
- [ ] **Verify:** From `apps/web`, run
      `node --test tests/quick-start-*.test.cjs tests/quickstart-*.test.cjs`,
      plus the web typecheck and lint, and inspect the panel after changes
      that affect rendering or interaction.
