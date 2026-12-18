### Fixed (vault)

- A scan confined to a linked worktree recognizes its owner's legacy vault namespace. Both the preview and apply forms of `vault gc --include-unmapped` report an error if a directory or entry in the scan could not be read.
- Agent access to the macOS vault and cloud credential store now stops before a Keychain lookup if Phantom cannot disable password dialogs.
