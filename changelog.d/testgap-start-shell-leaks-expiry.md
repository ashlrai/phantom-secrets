### Fixed (`phantom start` shell detection, `phantom leaks plan` and expiry table output)

- `phantom start` and `phantom setup` pick the export syntax from the shell's executable name only. A shell installed under a directory such as `/Users/fisher/.local/bin/zsh` used to get fish `set -gx` lines that zsh rejects, and `/home/pwsh-tools/bin/bash` got PowerShell lines.
- `phantom leaks plan` no longer answers "No active leak incidents" right after warning that unpersisted leak incidents exist; it now says no persisted incidents are planned.
- `phantom secrets-expiring-soon` keeps the DAYS LEFT column aligned under its header in a colour terminal.
