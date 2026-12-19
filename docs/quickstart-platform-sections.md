# Landing-page quickstart platform sections

The [landing-page install section](https://phm.dev/#install) is defined in
[`QuickStart.tsx`](../apps/web/src/components/landing/QuickStart.tsx). Its
operating-system selector lists **macOS**, **Windows**, and **Linux** in that
order. macOS is selected initially; selecting another platform displays its
card in place of the current card. Each card includes archive and SHA-256
sidecar links for two architectures, an installer source link, a caveat, and
one copyable command labeled “Download, verify, install, and check both
binaries.”

Choose your operating system below to install both binaries from the
[v0.8.11 GitHub release](https://github.com/ashlrai/phantom-secrets/releases/tag/v0.8.11).
The page provides the current copyable commands. Release identifiers and
installer digests are defined in
[`public-release.ts`](../apps/web/src/lib/public-release.ts). The displayed
`$` and `PS>` prompts are decorative and are not part of the copied text.
Review the linked installer and the [installation guide](getting-started.md#exact-github-assets-macos-linux-and-windows) before running a command.

## macOS

The card lists Apple Silicon and Intel archives and says Keychain is used when
available. It notes that the release is not notarized. Run this v0.8.11
command in a terminal. It uses a private temporary staging directory,
verifies `install.sh` with `shasum`, runs it, and checks both installed
binaries. The exit trap attempts cleanup.

```bash
(
set -euo pipefail
umask 077
phantom_stage="$(mktemp -d "${TMPDIR:-/tmp}/phantom-install.XXXXXX")"
phantom_installer="$phantom_stage/install.sh"
trap 'rm -f -- "$phantom_installer"; rmdir -- "$phantom_stage" 2>/dev/null || true' EXIT
curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 --output "$phantom_installer" https://raw.githubusercontent.com/ashlrai/phantom-secrets/2c93e578d8d1a8097b32c1cd89292e339681b77c/scripts/install.sh
printf '%s  %s\n' 094525f7982caaf534c1a19b2581dbee69a4b766687b593d5adda3f0ba9464a4 "$phantom_installer" | shasum -a 256 -c -
bash "$phantom_installer"
"$HOME/.phantom-secrets/bin/phantom" --version
"$HOME/.phantom-secrets/bin/phantom-mcp" --version
)
```

## Windows

The card lists ARM64 and x64 archives and says current-user Credential Manager
is used when available. It notes that the archives are not Authenticode-signed.
Run this v0.8.11 command in PowerShell. It downloads a unique temporary
`install.ps1`, verifies it with `Get-FileHash`, runs it, and checks both
installed executables. The `finally` block attempts to remove the temporary file.

```powershell
& {
$ErrorActionPreference = 'Stop'
$Installer = Join-Path $env:TEMP ('phantom-install-v0.8.11-{0}.ps1' -f [Guid]::NewGuid().ToString('N'))
try {
  Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/ashlrai/phantom-secrets/2c93e578d8d1a8097b32c1cd89292e339681b77c/scripts/install.ps1' -OutFile $Installer
  $Expected = 'db11ec07928802b5d951824af1c4bc9dfed8c7775b466d781f403a449152323c'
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

## Linux

The card lists ARM64 and x64 GNU archives, with a glibc 2.35 symbol ceiling;
musl and Alpine are not published. It identifies keyutils as the initial vault
and warns that it is session-persistent, not reboot-persistent. Run this
v0.8.11 command in a terminal. It verifies `install.sh` with `sha256sum` in
a private staging directory. The exit trap attempts cleanup.

```bash
(
set -euo pipefail
umask 077
phantom_stage="$(mktemp -d "${TMPDIR:-/tmp}/phantom-install.XXXXXX")"
phantom_installer="$phantom_stage/install.sh"
trap 'rm -f -- "$phantom_installer"; rmdir -- "$phantom_stage" 2>/dev/null || true' EXIT
curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 --output "$phantom_installer" https://raw.githubusercontent.com/ashlrai/phantom-secrets/2c93e578d8d1a8097b32c1cd89292e339681b77c/scripts/install.sh
printf '%s  %s\n' 094525f7982caaf534c1a19b2581dbee69a4b766687b593d5adda3f0ba9464a4 "$phantom_installer" | sha256sum -c -
bash "$phantom_installer"
"$HOME/.phantom-secrets/bin/phantom" --version
"$HOME/.phantom-secrets/bin/phantom-mcp" --version
)
```

The Unix staging directory uses `TMPDIR` or `/tmp` if unset or empty. It is not
the install directory. Cleanup is attempted after the trap is installed and is
not guaranteed. On Linux, configure the managed passphrase before `phantom
init` when using the encrypted-file backend, and keep it out of agent process
inheritance.

## Shared numbered steps

After the selected card and installation note, both steps appear for every
platform. Their receipts are illustrative, not actual command output.

1. **Verify both v0.8.11 binaries:** check the versions on PATH. This is
   separate from the installed-path checks inside the platform command. Both
   commands should report `0.8.11`.

   ```bash
   phantom --version
   phantom-mcp --version
   ```

2. **Protect one supported project:** from an owned Git repository, retain an
   independent provider recovery copy and start with a supported HTTP API key.

   ```bash
   phantom init
   ```

See the [platform step map](quickstart-platform-step-map.md) for the order of
installation stages and the [command presentation guide](quickstart-command-presentation.md)
for how the copy controls work. Keep secret values and managed mappings out of
agent context and public output.
