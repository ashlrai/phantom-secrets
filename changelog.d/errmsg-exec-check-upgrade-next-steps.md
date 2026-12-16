### Changed (more errors say what to run next)

- `phantom exec` refusals for `secret://` launcher references and `--refs-only`, vault read failures, `phantom check --staged` git failures, `phantom pull --from` with an unknown provider, and `phantom upgrade` refusals (cancelled challenge, plan changed, release assets missing, install target not writable, no releases found) now end with the exact command or form to use. Messages never include values.
