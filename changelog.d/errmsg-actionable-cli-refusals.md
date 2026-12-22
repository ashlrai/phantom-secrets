### Changed (clearer CLI errors)

- Fifteen refusals now say what happened and the exact next step: a vault read failure while checking a destination secret, a non-object `permissions` key in Claude settings, cloud and team terminal-required refusals, plaintext export, `--passphrase-file -`, a second proxy session, validate-watch reauthorization, self-update install-target checks and unverifiable checkouts. The destination-secret check is now one shared helper for add, copy, pull and import.
